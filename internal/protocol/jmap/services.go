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
	capabilities []string
	timeout      time.Duration
	transports   *transportFactory
	facts        atomic.Pointer[serviceFacts]
}

// serviceSet knows the owner of every capability and data type of one listener.
type serviceSet struct {
	all          []*service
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

		_ = json.Unmarshal(core[memberMaxCalls], &facts.maxCalls)
		_ = json.Unmarshal(core[memberMaxSize], &facts.maxSize)
	}

	s.facts.Store(facts)
}

// newServiceSet indexes the configured services; the result is nil without any.
func newServiceSet(cfg Config) (*serviceSet, error) {
	if len(cfg.Settings.Services) == 0 {
		return nil, nil
	}

	if cfg.ServiceSelector == nil {
		return nil, errors.New("jmap: services require a backend selector")
	}

	set := &serviceSet{byCapability: map[string]*service{}, byDataType: map[string]*service{}}

	for _, name := range slices.Sorted(maps.Keys(cfg.Settings.Services)) {
		set.add(name, cfg.Settings.Services[name], cfg)
	}

	return set, nil
}

// add registers one service with a transport whose response timeout is its own.
func (s *serviceSet) add(name string, settings config.JMAPServiceConfig, cfg Config) {
	cfg.Settings.Timeouts.BackendResponseHeader = settings.Timeout
	// A product must not close a connection on which a submission is just being written.
	cfg.Settings.Timeouts.Idle = config.NewDuration(min(cfg.Settings.Timeouts.Idle.Std(), serviceIdleTimeout))
	added := &service{
		name:         name,
		pool:         settings.BackendPool,
		capabilities: settings.Capabilities,
		timeout:      settings.Timeout.Std(),
		transports:   newTransportFactory(cfg),
	}

	s.all = append(s.all, added)

	for _, capability := range settings.Capabilities {
		s.byCapability[capability] = added
	}

	for _, dataType := range settings.DataTypes {
		s.byDataType[dataType] = added
	}
}

// ownerOfMethod returns the service that owns a method, or nil for the primary.
func (s *serviceSet) ownerOfMethod(method string) *service {
	dataType, _, _ := strings.Cut(method, "/")

	return s.byDataType[dataType]
}

// using returns the capabilities of a request that belong to one product.
func (s *serviceSet) using(named []string, owner *service) []string {
	kept := make([]string, 0, len(named))

	for _, capability := range named {
		if s.byCapability[capability] == owner || owner != nil && capability == capabilityCore {
			kept = append(kept, capability)
		}
	}

	return kept
}

// serveServices answers requests that concern more than the primary. It reports false, with the
// request still intact, when the primary alone answers it.
func (h *Handler) serveServices(call *clientCall) bool {
	if h.services == nil {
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

// toService sends a derived request to a backend of a service. No placement state is touched: the
// service holds no mailbox and may itself ask the mail store of the account. usable, if given, judges
// the complete answer before the request is recorded.
func (h *Handler) toService(call *clientCall, owner *service, request *http.Request, record *requestRecord, writer http.ResponseWriter, usable func() bool) {
	record.pool = owner.pool
	target := &statusWriter{ResponseWriter: writer}
	ctx := withRequestRecord(request.Context(), record)

	defer func() {
		if target.status >= http.StatusBadRequest || usable != nil && !usable() {
			record.setReason(reasonUnavailable)
		}

		h.recordRequest(context.WithoutCancel(ctx), record, target.status)
	}()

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
