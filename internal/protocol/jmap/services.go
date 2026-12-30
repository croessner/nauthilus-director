// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, version 3 of the License.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package jmap

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/croessner/nauthilus-director/internal/backend"
	"github.com/croessner/nauthilus-director/internal/config"
)

const (
	capabilityCore     = "urn:ietf:params:jmap:core"
	serviceIdleTimeout = 30 * time.Second

	factsLifetime = 5 * time.Minute
	factsRetry    = 30 * time.Second
)

// ServiceSelector chooses a backend of an unsharded service pool.
type ServiceSelector interface {
	SelectInPool(ctx context.Context, request backend.SelectionRequest) (backend.Backend, error)
}

// service is one product besides the listener's pool. A nil service stands for the primary, the mail
// store chosen by the account's shard.
type service struct {
	name         string
	pool         string
	protocol     string // of its own login, or empty if it belongs to the mail login
	blobPrefix   string
	sharedTypes  []string     // types whose objects it has besides the lead
	pushKey      atomic.Int32 // how its push key compares to the lead's
	capabilities []string
	timeout      time.Duration
	transports   *transportFactory
	facts        atomic.Pointer[serviceFacts]
}

// serviceSet knows the owner of every capability and data type of one listener. For one login it is a view, in which
// the lead stands in for the mail store that the login is not good for.
type serviceSet struct {
	all          []*service
	lead         *service   // answers what no other service owns; nil for the mail store
	denied       []*service // the login is not good for them
	byCapability map[string]*service
	byDataType   map[string]*service
}

// serviceFacts is what the last session of a service said about it.
type serviceFacts struct {
	read         time.Time
	known        bool // the service gave a session
	capabilities document
	maxCalls     int64
	maxSize      int64
}

// stale reports facts that a request should not rely on any more.
func (f *serviceFacts) stale() bool {
	return f == nil || time.Since(f.read) > factsLifetime || !f.known && time.Since(f.read) > factsRetry
}

// learn keeps what a session of the service says. A service that gives none keeps its earlier facts.
func (s *service) learn(session document) {
	facts := &serviceFacts{read: time.Now()}

	if session == nil {
		if last := s.facts.Load(); last != nil {
			facts.capabilities, facts.maxCalls, facts.maxSize = last.capabilities, last.maxCalls, last.maxSize
		}
	} else {
		facts.known, facts.capabilities = true, session.member(memberCapabilities)
		core := facts.capabilities.member(capabilityCore)

		// With a login of its own, the scopes of a token decide what the service offers. That says nothing about others.
		if s.protocol != "" {
			facts.capabilities = nil
		}

		_ = json.Unmarshal(core[memberMaxCalls], &facts.maxCalls)
		_ = json.Unmarshal(core[memberMaxSize], &facts.maxSize)
	}

	s.facts.Store(facts)
}

// newServiceSet indexes the configured services; the result is nil without any.
func newServiceSet(cfg Config) (*serviceSet, error) {
	if cfg.ServiceSelector == nil && (len(cfg.Settings.Services) > 0 || len(davSettings(cfg.Settings)) > 0) {
		return nil, errors.New("jmap: services require a backend selector")
	}

	if len(cfg.Settings.Services) == 0 {
		return nil, nil
	}

	set := &serviceSet{byCapability: map[string]*service{}, byDataType: map[string]*service{}}

	for _, name := range slices.Sorted(maps.Keys(cfg.Settings.Services)) {
		set.add(name, cfg.Settings.Services[name], cfg)
	}

	return set, nil
}

// newService creates a product with a transport whose response timeout is its own.
func newService(name string, pool string, timeout config.Duration, cfg Config) *service {
	cfg.Settings.Timeouts.BackendResponseHeader = timeout
	// A product must not close a connection on which a submission is just being written.
	cfg.Settings.Timeouts.Idle = config.NewDuration(min(cfg.Settings.Timeouts.Idle.Std(), serviceIdleTimeout))

	return &service{name: name, pool: pool, timeout: timeout.Std(), transports: newTransportFactory(cfg)}
}

// newDAVServices returns the products behind the open DAV entrances. Their names cannot be those of JMAP services.
func newDAVServices(cfg Config) map[endpoint]*service {
	services := map[endpoint]*service{}
	for target, dav := range davSettings(cfg.Settings) {
		services[target] = newService("dav:"+string(target), dav.BackendPool, dav.Timeout, cfg)
	}

	return services
}

// add registers one service.
func (s *serviceSet) add(name string, settings config.JMAPServiceConfig, cfg Config) {
	added := newService(name, settings.BackendPool, settings.Timeout, cfg)
	added.protocol, added.blobPrefix, added.capabilities, added.sharedTypes = settings.Protocol, settings.BlobPrefix, settings.Capabilities, settings.SharedTypes

	s.all = append(s.all, added)

	for _, capability := range settings.Capabilities {
		s.byCapability[capability] = added
	}

	for _, dataType := range settings.DataTypes {
		s.byDataType[dataType] = added
	}

	// Who has the events tells about their alerts (JMAP for calendars, section 6.4).
	if s.byDataType[typeCalendarEvent] == added {
		s.byDataType[typeCalendarAlert] = added
	}

	// Likewise for tasks (JMAP for tasks, section 5.4).
	if s.byDataType[typeTask] == added {
		s.byDataType[typeTaskAlert] = added
	}
}

// view returns the products that a login is good for. Without the mail store one of the others leads, preferably one
// that keeps files.
func (s *serviceSet) view(who principal) *serviceSet {
	if s == nil {
		return nil
	}

	view := &serviceSet{byCapability: s.byCapability, byDataType: s.byDataType}

	for _, owner := range s.all {
		if owner.protocol == "" && who.mail || owner.protocol != "" && slices.Contains(who.services, owner.name) {
			view.all = append(view.all, owner)
		} else {
			view.denied = append(view.denied, owner)
		}
	}

	if who.mail || len(view.all) == 0 {
		return view
	}

	lead := max(0, slices.IndexFunc(view.all, func(owner *service) bool { return owner.blobPrefix != "" }))
	view.lead = view.all[lead]
	view.all = slices.Delete(view.all, lead, lead+1)
	isLead := func(_ string, owner *service) bool { return owner == view.lead }
	view.byCapability, view.byDataType = maps.Clone(s.byCapability), maps.Clone(s.byDataType)

	maps.DeleteFunc(view.byCapability, isLead)
	maps.DeleteFunc(view.byDataType, isLead)

	return view
}

// leading returns the service that leads instead of the mail store, or nil.
func (s *serviceSet) leading() *service {
	if s == nil {
		return nil
	}

	return s.lead
}

// denies reports a service that the login is not good for.
func (s *serviceSet) denies(owner *service) bool {
	return owner != nil && slices.Contains(s.denied, owner)
}

// ownerOfMethod returns the service that owns a method, or nil for the lead. A method of a denied service goes to the
// lead, who does not execute it, because its capability is refused before.
func (s *serviceSet) ownerOfMethod(method string) *service {
	dataType, _, _ := strings.Cut(method, "/")

	owner := s.byDataType[dataType]
	if by := s.byCapability[capabilityAvailability]; method == methodAvailability && by != nil {
		owner = by
	}

	if !s.denies(owner) {
		return owner
	}

	return nil
}

// ownerOfBlob returns the service that a download path belongs to, or nil for the lead.
func (s *serviceSet) ownerOfBlob(escapedPath string) *service {
	// Encoding the prefix changes nothing for a product, so it must not for the director.
	file := strings.SplitAfterN(escapedPath, "/", 4)

	parts := strings.SplitN(file[len(file)-1], "/", 3)
	if len(parts) < 2 {
		return nil
	}

	blobID, err := url.PathUnescape(parts[1])
	if err != nil {
		return nil
	}

	for _, owner := range s.all {
		if owner.blobPrefix != "" && strings.HasPrefix(blobID, owner.blobPrefix) {
			return owner
		}
	}

	return nil
}

// using returns the capabilities of a request that belong to one product, nil being the lead.
func (s *serviceSet) using(named []string, owner *service) []string {
	kept := make([]string, 0, len(named))

	for _, capability := range named {
		if s.byCapability[capability] == owner || owner != nil && (capability == capabilityCore || owner.sharesCapability(capability)) {
			kept = append(kept, capability)
		}
	}

	return kept
}

// serveServices answers requests that concern more than the primary. It reports false, with the
// request still intact, when the primary alone answers it.
func (h *Handler) serveServices(call *clientCall) bool {
	if call.products == nil {
		return false
	}

	switch call.record.endpoint {
	case endpointSession:
		h.serveSession(call)

		return true
	case endpointAPI:
		return h.serveAPI(call)
	case endpointEventSource:
		return h.serveEvents(call)
	case endpointDownload:
		owner := call.products.ownerOfBlob(call.request.URL.EscapedPath())
		if owner != nil {
			h.passTo(call, owner)
		}

		return owner != nil
	default:
		return false
	}
}

// clientCall is one authenticated client request.
type clientCall struct {
	writer  *statusWriter
	request *http.Request
	record  *requestRecord
	who     principal
	// products are those the login is good for; nil if there is only the mail store.
	products *serviceSet
	// releases give back what the request holds of the listener's memory budgets.
	releases []func()
}

// subRequest derives a request to one product from the client's. Conditions, ranges and codings of
// the client would make the answer unreadable for the director and are left out. Without GetBody
// the transport repeats no request that it has begun to write.
func (c *clientCall) subRequest(ctx context.Context) *http.Request {
	request := c.request.Clone(ctx)

	for _, name := range []string{
		"Accept-Encoding", "Content-Length", "Expect", "If-Match", "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Range",
		// The client's key names its request, not each of the different ones made of it.
		"Idempotency-Key", "X-Idempotency-Key",
	} {
		request.Header.Del(name)
	}

	request.Body, request.GetBody, request.ContentLength = http.NoBody, nil, 0
	request.TransferEncoding, request.Trailer = nil, nil

	return request
}

// passTo sends the client's request to a service as it is. An API request must end within the timeout of the service as
// if it were divided; files and DAV answers may take longer.
func (h *Handler) passTo(call *clientCall, owner *service) {
	if call.record.endpoint == endpointAPI {
		ctx, cancel := context.WithTimeout(call.request.Context(), owner.timeout)
		defer cancel()

		call.request = call.request.WithContext(ctx)
	}

	h.sendToService(call, owner, call.request, call.record, call.writer)
}

// toLead sends a derived request to the mail store or to the service that leads instead of it.
func (h *Handler) toLead(call *clientCall, request *http.Request, record *requestRecord, writer http.ResponseWriter) {
	lead := call.products.leading()
	if lead == nil {
		h.toPrimary(call, request, record, writer)

		return
	}

	defer func() { call.record.adopt(record) }()

	h.sendToService(call, lead, request.WithContext(withRequestRecord(request.Context(), record)), record, &statusWriter{ResponseWriter: writer})
}

// toPrimary sends a derived request through the ordinary pipeline of the listener. The placement of
// the account is held until the answer is complete and not longer.
func (h *Handler) toPrimary(call *clientCall, request *http.Request, record *requestRecord, writer http.ResponseWriter) {
	defer func() { call.record.adopt(record) }()

	request = request.WithContext(withRequestRecord(request.Context(), record))
	target := &statusWriter{ResponseWriter: writer}

	lease, ok := h.routeAndPlace(target, request, record, record.endpoint, call.who)
	if ok {
		defer h.closeLease(lease)

		h.forward(target, request, record, record.endpoint, lease)
	} else {
		record.notSent = true
	}
}

// toService sends a derived request to a service and records it. usable, if given, judges the complete
// answer before.
func (h *Handler) toService(call *clientCall, owner *service, request *http.Request, record *requestRecord, writer http.ResponseWriter, usable func() bool) {
	target := &statusWriter{ResponseWriter: writer}
	ctx := withRequestRecord(request.Context(), record)

	defer func() {
		if target.status >= http.StatusBadRequest || usable != nil && !usable() {
			record.setReason(reasonUnavailable)
		}

		h.recordRequest(context.WithoutCancel(ctx), record, target.status)
	}()

	h.sendToService(call, owner, request.WithContext(ctx), record, target)
}

// sendToService sends a request to a backend of a service. No placement state is touched: the service
// holds no mailbox and may itself ask the mail store of the account.
func (h *Handler) sendToService(call *clientCall, owner *service, request *http.Request, record *requestRecord, target *statusWriter) {
	record.pool = owner.pool
	ctx := request.Context()

	selected, err := h.config.ServiceSelector.SelectInPool(ctx, backend.SelectionRequest{
		AccountKey:  strings.ToLower(call.who.account),
		Tenant:      strings.TrimSpace(h.config.DefaultTenant),
		Protocol:    Protocol,
		BackendPool: owner.pool,
	})

	downstream, connected := downstreamFromContext(ctx)
	if err != nil || !connected {
		record.setReason(placementReason(err))
		record.notSent = true

		h.writeProblem(target, http.StatusServiceUnavailable, "no backend available")

		return
	}

	record.backendIdentifier = selected.Identifier
	record.shardTag = selected.ShardTag
	ctx = withProxyTarget(ctx, proxyTarget{backend: selected, downstream: downstream, record: record, service: owner})

	if record.endpoint == endpointEventSource && owner == call.products.leading() {
		streamCtx, stop := h.superviseServiceStream(ctx, call.who, selected.Identifier, record)
		defer stop()

		ctx = streamCtx
	}

	// The service gets the credentials of the user and nothing else that belongs to another product.
	request = request.WithContext(ctx)
	request.Header.Del("Cookie")

	h.proxy.ServeHTTP(target, request)
}

// subRecord starts the observation of one derived request.
func (c *clientCall) subRecord() *requestRecord {
	record := newRequestRecord(c.record.method)
	record.endpoint, record.auth = c.record.endpoint, c.record.auth

	return record
}

// readOnly reports whether a method of this name changes nothing. An unknown name may.
func readOnly(method string) bool {
	_, verb, _ := strings.Cut(method, "/")

	return slices.Contains([]string{"get", "changes", "query", "queryChanges", "parse", "lookup", "validate", "echo"}, verb)
}

// backoff is the time before attempt n+1 to open a stream again. Its random part keeps the streams of
// all clients from returning to a restarted service at the same moment.
func backoff(attempt int) time.Duration {
	most := min(time.Second<<min(attempt, 6), time.Minute)

	return most/2 + rand.N(most/2)
}
