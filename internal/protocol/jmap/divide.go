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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"time"
)

const (
	maxDividedCalls     = 64
	unknownSessionState = "-"
	// Every change may get an answer of the first size, or its share of the second if there are many.
	// The reads of a request share the last.
	changeResponse     = 4 << 20
	maxChangeResponses = 64 << 20
	maxReadResponses   = 12 << 20
	// bodyCopies is how often a request is in memory while it is divided.
	bodyCopies        = 4
	contentTypeJSON   = "application/json"
	problemLimit      = "urn:ietf:params:jmap:error:limit"
	problemNotJSON    = "urn:ietf:params:jmap:error:notJSON"
	problemNotRequest = "urn:ietf:params:jmap:error:notRequest"
	problemUnknown    = "urn:ietf:params:jmap:error:unknownCapability"
)

// division says which product each part of a request belongs to.
type division struct {
	owners  []*service   // of each call
	joint   [][]*service // of each call that the lead answers together with services
	touched []*service   // the services that a call or a capability names
	owned   bool         // a service takes part in a call
	denied  bool         // a capability belongs to a service that the login is not good for
	changes int          // the runs that may change something
}

// divide classifies a request.
func (s *serviceSet) divide(e *envelope) division {
	d := division{owners: make([]*service, len(e.calls)), joint: make([][]*service, len(e.calls))}

	touch := func(owner *service) {
		if owner != nil && !slices.Contains(d.touched, owner) {
			d.touched = append(d.touched, owner)
		}
	}

	for _, capability := range e.using {
		if owner := s.byCapability[capability]; s.denies(owner) {
			d.denied = true
		} else {
			touch(owner)
		}
	}

	changing := false

	for index, call := range e.calls {
		owner := s.ownerOfMethod(call.name)
		d.owners[index] = owner

		if owner == nil {
			d.joint[index] = s.sharersOf(call.name, e.using)
		}

		d.owned = d.owned || owner != nil || len(d.joint[index]) > 0

		touch(owner)

		if d.startsRun(index) {
			changing = false
		}

		if !changing && !readOnly(call.name) {
			d.changes += 1 + len(d.joint[index])
			changing = true
		}
	}

	return d
}

// startsRun reports whether a call cannot go to its product together with the one before it.
func (d *division) startsRun(index int) bool {
	return index == 0 || d.owners[index] != d.owners[index-1] || len(d.joint[index]) > 0 || len(d.joint[index-1]) > 0
}

// serveAPI divides a request among its owners. A request for the primary alone is left to the caller.
func (h *Handler) serveAPI(call *clientCall) bool {
	parsed, body := h.readAPI(call)
	if parsed == nil {
		return true
	}

	parts := call.products.divide(parsed)
	if parts.denied {
		h.refuseRequest(call, problemUnknown, "")

		return true
	}

	if len(parts.touched) == 0 && !parts.owned {
		setBody(call.request, body)

		return false
	}

	// Only a request that needs a service waits for one.
	if parts.owned {
		h.learnFacts(call, parts.touched)
	}

	if kind, limit := call.products.inadmissible(parsed, parts, int64(len(body))); kind != "" {
		h.refuseRequest(call, kind, limit)

		return true
	}

	if !parts.owned {
		rewritten, err := parsed.withUsing(call.products.using(parsed.using, nil))
		if err != nil {
			h.refuseRequest(call, problemNotRequest, "")

			return true
		}

		setBody(call.request, rewritten)

		return false
	}

	share := min(changeResponse, maxChangeResponses/max(parts.changes, 1))

	held := maxReadResponses + parts.changes*share
	if !h.reserve(call, &h.answers, int64(held)) {
		return true
	}

	divided := &dividedRequest{
		handler: h, call: call, envelope: parsed, parts: parts, created: map[string]string{}, held: held, share: share, changes: parts.changes,
		references: resolver{size: h.config.Settings.Limits.MaxRequestBodyBytes, work: maxReferenceWork},
	}
	maps.Copy(divided.created, parsed.createdIDs)
	divided.serve()

	return true
}

// readAPI reads the client's request. It returns nothing when the client has its answer.
func (h *Handler) readAPI(call *clientCall) (*envelope, []byte) {
	size := call.request.ContentLength
	if size < 0 {
		size = h.config.Settings.Limits.MaxRequestBodyBytes
	}

	if !h.reserve(call, &h.budget, bodyCopies*size) {
		return nil, nil
	}

	body, err := io.ReadAll(call.request.Body)
	if err != nil {
		h.writeBodyFailure(call, err)

		return nil, nil
	}

	// The products read a doubtful request in their own ways, so it goes to none.
	parsed, err := parseEnvelope(body)
	if err != nil {
		switch {
		case errors.Is(err, errNotIJSON):
			h.refuseRequest(call, problemNotJSON, "")
		case errors.Is(err, errTooComplex):
			h.refuseRequest(call, problemLimit, memberMaxSize)
		default:
			h.refuseRequest(call, problemNotRequest, "")
		}

		return nil, nil
	}

	return parsed, body
}

// learnFacts asks the services of a request for their sessions if the last ones are too old.
func (h *Handler) learnFacts(call *clientCall, touched []*service) {
	var stale []*service

	for _, owner := range touched {
		if owner.facts.Load().stale() {
			stale = append(stale, owner)
		}
	}

	if len(stale) > 0 {
		h.serviceSessions(call, stale)
	}
}

// inadmissible names the request-level error of a request that the director or a service would refuse
// in part, before any part is executed.
func (s *serviceSet) inadmissible(e *envelope, parts division, size int64) (kind string, limit string) {
	if parts.owned && len(e.calls) > maxDividedCalls {
		return problemLimit, memberMaxCalls
	}

	for _, owner := range parts.touched {
		facts := owner.facts.Load()
		if facts == nil || facts.capabilities == nil {
			continue
		}

		if slices.ContainsFunc(e.using, func(capability string) bool {
			return s.byCapability[capability] == owner && facts.capabilities[capability] == nil
		}) {
			return problemUnknown, ""
		}

		if limit := facts.exceeded(len(e.calls), size); parts.owned && limit != "" {
			return problemLimit, limit
		}
	}

	return "", ""
}

// exceeded names the limit of the service that a request is beyond.
func (f *serviceFacts) exceeded(calls int, size int64) string {
	switch {
	case f.maxCalls > 0 && int64(calls) > f.maxCalls:
		return memberMaxCalls
	case f.maxSize > 0 && size > f.maxSize:
		return memberMaxSize
	default:
		return ""
	}
}

// refuseRequest answers a request that no product gets.
func (h *Handler) refuseRequest(call *clientCall, kind string, limit string) {
	call.record.setReason(reasonUnsupported)
	h.writeRequestError(call.writer, kind, limit)
}

// setBody gives a request a body from memory.
func setBody(request *http.Request, body []byte) {
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.TransferEncoding = nil
	request.Header.Del("Content-Length")
}

// writeBodyFailure answers a request body that could not be read.
func (h *Handler) writeBodyFailure(call *clientCall, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		call.record.setReason(reasonBodyTooLarge)
		h.writeProblem(call.writer, http.StatusRequestEntityTooLarge, "request body too large")

		return
	}

	call.record.setReason(reasonCanceled)
	h.writeProblem(call.writer, http.StatusBadRequest, "request body not readable")
}

// writeRequestError answers a request-level error of RFC 8620 section 3.6.1.
func (h *Handler) writeRequestError(writer http.ResponseWriter, kind string, limit string) {
	document := map[string]any{"type": kind, "status": http.StatusBadRequest}
	if limit != "" {
		document["limit"] = limit
	}

	body, err := encodeJSON(document)
	if err != nil {
		body = nil
	}

	writer.Header().Set(headerContentType, problemContentType)
	writer.Header().Set(headerNoSniff, headerNoSniffValue)
	writer.Header().Set(headerCacheControl, headerNoStore)
	writer.WriteHeader(http.StatusBadRequest)
	_, _ = writer.Write(body)
}

// dividedRequest is one API request with calls for more than the primary. Its calls run in order,
// in runs of one owner, and no run is ever sent twice.
type dividedRequest struct {
	handler  *Handler
	call     *clientCall
	envelope *envelope
	parts    division

	created    map[string]string
	responses  []invocation
	state      string // the primary's session state
	started    bool   // a run was sent
	answered   bool   // the client has its answer already
	held       int    // what responses may still occupy
	share      int    // what the answer to a change may always occupy
	changes    int    // the runs still to come that may change something
	references resolver
	hurry      bool // the client can do without the answer that comes next
}

// runCall is a call of a run. One with a failure is answered here and not sent.
type runCall struct {
	invocation

	failure string
}

// serve executes all runs and joins their responses.
func (d *dividedRequest) serve() {
	calls, owners := d.envelope.calls, d.parts.owners

	// After this time no run begins, so that one request cannot last as long as all its runs may.
	until := time.Now().Add(d.longest())

	if owners[0] != nil && !d.preflight() {
		return
	}

	for start := 0; start < len(calls); {
		end := start + 1
		for end < len(calls) && !d.parts.startsRun(end) {
			end++
		}

		if run := d.resolve(calls[start:end]); time.Now().After(until) {
			d.refuse(run, func(invocation) string { return errorServerUnavailable })
		} else if sharers := d.parts.joint[start]; len(sharers) > 0 {
			d.serveJoint(run[0], sharers)
		} else {
			d.send(owners[start], run)
		}

		if d.answered || d.call.request.Context().Err() != nil {
			return
		}

		start = end
	}

	d.finish()
}

// longest is the largest timeout of the products.
func (d *dividedRequest) longest() time.Duration {
	most := d.leadTimeout()

	for _, owner := range d.parts.touched {
		most = max(most, owner.timeout)
	}

	return most
}

// leadTimeout is the timeout of the lead.
func (d *dividedRequest) leadTimeout() time.Duration {
	if lead := d.call.products.leading(); lead != nil {
		return lead.timeout
	}

	return d.handler.config.Settings.Timeouts.BackendResponseHeader.Std()
}

// resolve prepares the calls of one run with the results of the earlier ones.
func (d *dividedRequest) resolve(calls []invocation) []runCall {
	run := make([]runCall, len(calls))

	for index, call := range calls {
		run[index].invocation = call

		args, err := d.references.resolve(call.args, d.responses)
		if err != nil {
			run[index].failure = referenceError(err)
		} else {
			run[index].args = args
		}
	}

	return run
}

// referenceError names the method error for a reference that was not replaced.
func referenceError(err error) string {
	if errors.Is(err, errCaptureLimit) {
		return errorRequestTooLarge
	}

	return errorInvalidResultReference
}

// preflight lets the primary check its part of "using" before a service changes anything, and learns
// the session state. It reports false when the client has its answer.
func (d *dividedRequest) preflight() bool {
	echo := invocation{name: "Core/echo", args: json.RawMessage("{}"), id: "0"}

	got, parsed, record := d.exchange(nil, []invocation{echo}, nil, changeResponse)
	if parsed != nil && len(parsed.Responses) == 1 && parsed.Responses[0].name == echo.name && parsed.Responses[0].id == echo.id {
		d.state = parsed.SessionState

		return true
	}

	d.fail(got, record)

	return false
}

// fail answers the client with the primary's refusal. Nothing has been executed before it.
func (d *dividedRequest) fail(got *capture, record *requestRecord) {
	d.call.record.setReason(record.reasonClass())
	d.handler.passOn(d.call.writer, got)

	d.answered = true
}

// refused reports a status by which a product says that it has executed no method.
func refused(status int) bool {
	return status >= http.StatusBadRequest && status < http.StatusInternalServerError || status == http.StatusServiceUnavailable
}

// usingAt returns the capabilities that one product gets for calls.
func (d *dividedRequest) usingAt(owner *service, calls []invocation) []string {
	using := d.call.products.using(d.envelope.using, owner)
	if owner != nil && len(calls) > 0 && calls[0].name == typePushSubscription+"/"+verbSet {
		using = append(using, capabilityJoined)
	}

	return using
}

// exchange sends calls to one product and returns its answer, parsed if it is a JMAP response. The
// product's timeout bounds the whole of it, the body of the answer included.
func (d *dividedRequest) exchange(owner *service, calls []invocation, created map[string]string, limit int) (got *capture, parsed *answer, record *requestRecord) {
	record, got = d.call.subRecord(), newCapture(limit)

	if created == nil {
		created = map[string]string{}
	}

	body, err := d.envelope.request(d.usingAt(owner, calls), calls, created)
	if err != nil {
		record.notSent = true

		return got, parsed, record
	}

	timeout := d.leadTimeout()

	if owner != nil {
		timeout = owner.timeout

		// Resolved references may have made the request larger than the service takes.
		if facts := owner.facts.Load(); facts != nil && facts.maxSize > 0 && int64(len(body)) > facts.maxSize {
			record.notSent, record.tooLarge = true, true

			return got, parsed, record
		}
	}

	if d.hurry {
		timeout = min(timeout, sessionServiceTimeout)
	}

	ctx, cancel := context.WithTimeout(d.call.request.Context(), timeout)
	defer cancel()

	request := d.call.subRequest(ctx)
	setBody(request, body)

	// The record is there before anything is sent, because the proxy may leave with a panic.
	got.fill(func() {
		if owner == nil {
			d.handler.toLead(d.call, request, record, got)
		} else {
			d.handler.toService(d.call, owner, request, record, got, func() bool {
				parsed = parseAnswer(got)

				return parsed != nil
			})
		}
	})

	if owner == nil {
		parsed = parseAnswer(got)
	}

	return got, parsed, record
}

// toSend returns the calls of a run without a failure, and whether the run was counted as a change.
func toSend(run []runCall) (calls []invocation, changing bool) {
	for _, call := range run {
		changing = changing || !readOnly(call.name)

		if call.failure == "" {
			calls = append(calls, call.invocation)
		}
	}

	return calls, changing
}

// send executes one run and appends one or more responses for each of its calls.
func (d *dividedRequest) send(owner *service, run []runCall) {
	calls, changing := toSend(run)
	if changing {
		d.changes--
	}

	// What a change has done must reach the client, so the later changes keep their share.
	limit := d.held - d.changes*d.share
	if len(calls) == 0 || limit <= 0 {
		d.refuse(run, func(invocation) string { return errorRequestTooLarge })

		return
	}

	got, parsed, record := d.exchange(owner, calls, d.created, limit)
	first := !d.started
	d.started = true

	if parsed != nil && answersOnly(parsed.Responses, calls) {
		d.accept(owner, run, parsed, got.body.Len())

		return
	}

	// Nothing else has happened yet, so the client sees the primary as it would without services,
	// and learns from any product that it needs other credentials.
	if first && !got.broken && (owner == nil && got.status != http.StatusOK || got.status == http.StatusUnauthorized) {
		d.fail(got, record)

		return
	}

	d.call.record.setReason(cmp.Or(record.failure(), reasonUnavailable))
	d.refuse(run, func(call invocation) string { return failureOf(got, record, call.name) })
}

// accept keeps what a product answered to one run.
func (d *dividedRequest) accept(owner *service, run []runCall, parsed *answer, size int) {
	d.held -= size
	d.responses = append(d.responses, arrange(run, parsed.Responses)...)
	maps.Copy(d.created, parsed.CreatedIDs)

	if owner == nil {
		d.state = parsed.SessionState
	}
}

// answersOnly reports responses that all belong to a call of the run.
func answersOnly(responses []invocation, calls []invocation) bool {
	return !slices.ContainsFunc(responses, func(response invocation) bool {
		return !slices.ContainsFunc(calls, func(call invocation) bool { return call.id == response.id })
	})
}

// arrange puts the responses of a product in the order of the calls, with an error for each call that
// has none. Of several calls with one ID the last ones have a single response, the first has all others.
func arrange(run []runCall, responses []invocation) []invocation {
	arranged := make([]invocation, 0, len(responses))
	byID, waiting := map[string][]invocation{}, map[string]int{}

	for _, response := range responses {
		byID[response.id] = append(byID[response.id], response)
	}

	for _, call := range run {
		if call.failure == "" {
			waiting[call.id]++
		}
	}

	for _, call := range run {
		if call.failure != "" {
			arranged = append(arranged, methodError(call.failure, call.id))

			continue
		}

		waiting[call.id]--

		own := len(byID[call.id]) - waiting[call.id]
		if own <= 0 {
			arranged = append(arranged, methodError(openFailure(call.name), call.id))

			continue
		}

		arranged = append(arranged, byID[call.id][:own]...)
		byID[call.id] = byID[call.id][own:]
	}

	return arranged
}

// openFailure names the method error for a call that may have been executed.
func openFailure(method string) string {
	if readOnly(method) {
		return errorServerUnavailable
	}

	return errorServerPartialFail
}

// refuse answers every call of a run with a method error.
func (d *dividedRequest) refuse(run []runCall, kind func(invocation) string) {
	for _, call := range run {
		failure := call.failure
		if failure == "" {
			failure = kind(call.invocation)
		}

		d.responses = append(d.responses, methodError(failure, call.id))
	}
}

// failureOf names the method error for a call whose request failed.
func failureOf(got *capture, record *requestRecord, method string) string {
	switch {
	case record.tooLarge:
		return errorRequestTooLarge
	case record.notSent:
		return errorServerUnavailable
	case !got.broken && (got.status == http.StatusUnauthorized || got.status == http.StatusForbidden):
		return errorForbidden
	case !got.broken && (got.status == http.StatusBadRequest || got.status == http.StatusRequestEntityTooLarge):
		return errorServerFail // it would fail again
	case !got.broken && refused(got.status):
		return errorServerUnavailable
	default:
		return openFailure(method)
	}
}

// parseAnswer reads a complete JMAP response, or returns nil.
func parseAnswer(got *capture) *answer {
	if !got.complete() {
		return nil
	}

	var parsed answer
	if json.Unmarshal(got.body.Bytes(), &parsed) != nil || parsed.Responses == nil {
		return nil
	}

	return &parsed
}

// finish writes the joined response, one method response after the other.
func (d *dividedRequest) finish() {
	rest := map[string]any{"sessionState": cmp.Or(d.state, unknownSessionState)}
	if d.envelope.createdIDs != nil {
		rest[memberCreatedIDs] = d.created
	}

	end, err := encodeJSON(rest)
	if err != nil {
		d.call.record.setReason(reasonUnavailable)
		d.handler.writeProblem(d.call.writer, http.StatusBadGateway, "responses not joined")

		return
	}

	header := d.call.writer.Header()
	header.Set(headerContentType, contentTypeJSON)
	header.Set(headerNoSniff, headerNoSniffValue)
	header.Set(headerCacheControl, headerNoStore)
	d.call.writer.WriteHeader(http.StatusOK)

	separator := `{"methodResponses":[`

	for _, response := range d.responses {
		raw, err := encodeJSON(response)
		if err != nil {
			panic(http.ErrAbortHandler) // the client must not take a part for the whole
		}

		if _, err := io.WriteString(d.call.writer, separator); err != nil {
			return
		}

		if _, err := d.call.writer.Write(raw); err != nil {
			return
		}

		separator = ","
	}

	// Every call has a response, and a divided request has a call.
	_, _ = io.WriteString(d.call.writer, "],")
	_, _ = d.call.writer.Write(end[1:])
}
