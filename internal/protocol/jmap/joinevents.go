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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	contentTypeEvents = "text/event-stream"
	headerLastEventID = "Last-Event-Id"
	eventIDPrefix     = "nd1."
	// unknownEventID makes a product announce its current states, because it differs from them.
	unknownEventID  = "0"
	maxEventBytes   = 64 << 10
	maxEventIDBytes = 4 << 10
	// eventWriteTimeout ends a stream whose client does not read.
	eventWriteTimeout = 30 * time.Second

	eventState      = "state"
	paramTypes      = "types"
	paramCloseAfter = "closeafter"
	paramPing       = "ping"
	allTypes        = "*"

	// typeCalendarAlert and typeTaskAlert have no objects and no state. They only stand for the events of their names.
	typeCalendarEvent  = "CalendarEvent"
	typeCalendarAlert  = "CalendarAlert"
	eventCalendarAlert = "calendarAlert"
	typeTask           = "Task"
	typeTaskAlert      = "TaskAlert"
	eventTaskAlert     = "taskAlert"
)

// alertTypes are the data types by the names of their events.
var alertTypes = map[string]string{eventCalendarAlert: typeCalendarAlert, eventTaskAlert: typeTaskAlert}

// eventWants are the data types a client listens for.
type eventWants struct {
	all   bool
	types map[string]bool
}

// includes reports a wanted type.
func (w eventWants) includes(dataType string) bool { return w.all || w.types[dataType] }

// serveEvents joins the event streams of the products whose types the client wants (RFC 8620
// section 7.3). It reports false when the primary owns all of them.
func (h *Handler) serveEvents(call *clientCall) bool {
	query := call.request.URL.Query()
	wants := eventWants{types: map[string]bool{}}

	for name := range strings.SplitSeq(query.Get(paramTypes), ",") {
		wants.types[strings.TrimSpace(name)] = true
	}

	wants.all = len(wants.types) == 1 && wants.types[allTypes]

	var owners []*service

	for _, owner := range call.products.all {
		if call.products.ownsWanted(owner, wants) {
			owners = append(owners, owner)
		}
	}

	if len(owners) == 0 {
		return false
	}

	ctx, cancel := context.WithCancel(call.request.Context())
	joined := &joinedStream{
		handler: h, call: call, wants: wants, owners: owners, end: cancel,
		once: query.Get(paramCloseAfter) == eventState,
		ids:  decodeEventID(call.request.Header.Get(headerLastEventID)), resumed: call.request.Header.Get(headerLastEventID) != "",
	}

	defer joined.followers.Wait()
	defer cancel()

	joined.lead(ctx, query)

	return true
}

// ownsWanted reports whether a service owns one of the wanted types.
func (s *serviceSet) ownsWanted(owner *service, wants eventWants) bool {
	if slices.ContainsFunc(owner.sharedTypes, func(dataType string) bool {
		return dataType != typePushSubscription && wants.includes(dataType) // subscriptions have no state
	}) {
		return true
	}

	for dataType, by := range s.byDataType {
		if by == owner && wants.includes(dataType) {
			return true
		}
	}

	return false
}

// joinedStream is one event stream of a client that several products feed.
type joinedStream struct {
	handler   *Handler
	call      *clientCall
	wants     eventWants
	owners    []*service
	once      bool // it ends after the first state event
	end       context.CancelFunc
	followers sync.WaitGroup

	mu      sync.Mutex
	ids     map[string]string // the last event ID of each product by its name
	resumed bool              // the client was connected before
	done    bool
}

// lead runs the stream of the primary, which carries the session lease and the pings. The others
// start when it is open, and all end with it.
func (j *joinedStream) lead(ctx context.Context, query url.Values) {
	// The primary checks the parameters. The first state event may be another product's, so the
	// primary does not close.
	if j.once {
		query.Set(paramCloseAfter, "no")
	}

	request := j.request(ctx, query, j.lastID(nil))
	source := &eventSource{joined: j, answer: newCapture(maxEventBytes), open: func(header http.Header) {
		copyHeader(j.call.writer.Header(), header)
		j.call.writer.WriteHeader(http.StatusOK)

		if j.write("") != nil {
			j.end()

			return
		}

		for _, owner := range j.owners {
			j.followers.Go(func() { j.follow(ctx, owner, query) })
		}
	}}

	record := j.call.subRecord()
	broken := aborted(func() { j.handler.toLead(j.call, request, record, source) })

	if reason := record.failure(); reason != "" {
		j.call.record.setReason(reason)
	}

	switch {
	case !source.opened:
		source.answer.broken = source.answer.broken || broken
		j.handler.passOn(j.call.writer, source.answer)
	case broken && !j.finished():
		// The client must see that the stream broke off, as it would without services.
		j.end()
		j.followers.Wait()
		panic(http.ErrAbortHandler)
	}
}

// follow keeps the stream of one service open. The client learns nothing of its interruptions: the
// service announces what changed meanwhile.
func (j *joinedStream) follow(ctx context.Context, owner *service, query url.Values) {
	values := url.Values{paramTypes: {allTypes}, paramCloseAfter: {"no"}, paramPing: {"0"}}
	if query.Get(paramPing) != "" {
		values.Set(paramPing, query.Get(paramPing))
	}

	lastID := j.lastID(owner)

	served := false

	for attempt := 0; ctx.Err() == nil; attempt++ {
		source := &eventSource{joined: j, owner: owner, answer: newCapture(maxEventBytes)}

		if !contain(func() {
			j.handler.toService(j.call, owner, j.request(ctx, values, lastID), j.call.subRecord(), source, nil)
		}) {
			return
		}

		// Credentials that the service took before are no longer valid; the client has to connect with
		// others. A service that never took them must not cost the client the news of the primary.
		if served && source.answer.status == http.StatusUnauthorized {
			j.end()

			return
		}

		if source.opened {
			attempt, served = 0, true
		}

		j.resume()
		lastID = j.lastID(owner)

		select {
		case <-ctx.Done():
		case <-time.After(backoff(attempt)):
		}
	}
}

// request derives the request for the stream of one product.
func (j *joinedStream) request(ctx context.Context, query url.Values, lastID string) *http.Request {
	request := j.call.subRequest(ctx)
	request.URL.RawQuery = query.Encode()
	request.Header.Del(headerLastEventID)

	if lastID != "" {
		request.Header.Set(headerLastEventID, lastID)
	}

	return request
}

// productName is the key of a product in an event ID.
func productName(owner *service) string {
	if owner == nil {
		return ""
	}

	return owner.name
}

// lastID returns the last event ID of one product. Without one nobody knows what a client missed that
// comes back, so the product has to announce its states.
func (j *joinedStream) lastID(owner *service) string {
	j.mu.Lock()
	defer j.mu.Unlock()

	if id := j.ids[productName(owner)]; id != "" || !j.resumed {
		return id
	}

	return unknownEventID
}

// resume notes that the client may have missed something.
func (j *joinedStream) resume() {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.resumed = true
}

// write sends text to the client, who has a limited time to take it.
func (j *joinedStream) write(text string) error {
	control := http.NewResponseController(j.call.writer)
	if err := control.SetWriteDeadline(time.Now().Add(eventWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}

	if _, err := io.WriteString(j.call.writer, text); err != nil {
		return err
	}

	if err := control.Flush(); err != nil {
		return err
	}

	if err := control.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}

	return nil
}

// finished reports that the stream ended as the client asked.
func (j *joinedStream) finished() bool {
	j.mu.Lock()
	defer j.mu.Unlock()

	return j.done
}

// event is one server-sent event, or a comment.
type event struct {
	name, id, data string
	hasID          bool
	comment        string
}

// pass gives an event of one product to the client, reduced to the types this product owns.
func (j *joinedStream) pass(owner *service, e event) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.done {
		return http.ErrAbortHandler
	}

	if e.hasID {
		j.ids[productName(owner)] = e.id
	}

	out := j.render(owner, e)
	if out == "" {
		return nil
	}

	if err := j.write(out); err != nil {
		j.end()

		return err
	}

	if j.done {
		j.end()
	}

	return nil
}

// render writes an event for the client, or nothing if it does not concern the client.
func (j *joinedStream) render(owner *service, e event) string {
	switch {
	case e.name == eventState && e.data != "":
		data, ok := j.owned(owner, e.data)
		if !ok {
			return ""
		}

		j.done = j.once

		return "event: " + eventState + "\nid: " + encodeEventID(j.ids) + "\ndata: " + data + "\n\n"
	case e.data == "" && e.hasID:
		return "id: " + encodeEventID(j.ids) + "\n\n"
	case (owner != nil || alertTypes[e.name] != "") && !j.alerts(owner, e):
		return "" // pings come from the primary
	case e.data != "" && e.hasID:
		return "event: " + e.name + "\nid: " + encodeEventID(j.ids) + "\ndata: " + strings.ReplaceAll(e.data, "\n", "\ndata: ") + "\n\n"
	case e.data != "":
		return "event: " + e.name + "\ndata: " + strings.ReplaceAll(e.data, "\n", "\ndata: ") + "\n\n"
	case e.comment != "":
		return e.comment + "\n\n"
	default:
		return ""
	}
}

// alerts reports the alert of a calendar event or a task that the client wants to hear of.
func (j *joinedStream) alerts(owner *service, e event) bool {
	dataType := alertTypes[e.name]

	return dataType != "" && j.call.products.byDataType[dataType] == owner && j.wants.includes(dataType)
}

// owned reduces a StateChange object to the wanted types of one product.
func (j *joinedStream) owned(owner *service, data string) (string, bool) {
	var change document
	if json.Unmarshal([]byte(data), &change) != nil {
		return "", false
	}

	accounts := change.member("changed")
	for id := range accounts {
		states := accounts.member(id)
		for dataType := range states {
			if !j.call.products.tells(owner, dataType) || !j.wants.includes(dataType) {
				delete(states, dataType)
			}
		}

		if delete(accounts, id); len(states) > 0 {
			accounts.put(id, states)
		}
	}

	if len(accounts) == 0 {
		return "", false
	}

	change.put("changed", accounts)

	raw, err := encodeJSON(change)

	return string(raw), err == nil
}

// encodeEventID joins the event IDs of all products to one. If they are too long, the empty ID makes
// every product announce its states when the client comes back.
func encodeEventID(ids map[string]string) string {
	raw, err := encodeJSON(ids)
	if err != nil || len(eventIDPrefix)+base64.RawURLEncoding.EncodedLen(len(raw)) > maxEventIDBytes {
		return eventIDPrefix
	}

	return eventIDPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// decodeEventID divides a joined event ID. One without its form is the primary's own, from before
// there were services.
func decodeEventID(value string) map[string]string {
	encoded, joined := strings.CutPrefix(value, eventIDPrefix)

	switch {
	case value == "" || len(value) > maxEventIDBytes:
		return map[string]string{}
	case !joined:
		return map[string]string{"": value}
	}

	ids := map[string]string{}

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(raw, &ids) != nil || ids == nil {
		return map[string]string{}
	}

	for name, id := range ids {
		if strings.ContainsFunc(id, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			delete(ids, name)
		}
	}

	return ids
}

// eventSource is the http.ResponseWriter that reads the event stream of one product. Any other
// answer is kept.
type eventSource struct {
	joined *joinedStream
	owner  *service
	open   func(http.Header)
	answer *capture
	opened bool

	line    []byte
	pending event
	size    int
}

// Header returns the header of the product's answer.
func (s *eventSource) Header() http.Header { return s.answer.Header() }

// WriteHeader opens the stream when the answer is one.
func (s *eventSource) WriteHeader(status int) {
	s.answer.WriteHeader(status)

	if s.opened || s.answer.status != http.StatusOK || !strings.HasPrefix(s.answer.header.Get(headerContentType), contentTypeEvents) {
		return
	}

	s.opened = true

	if s.open != nil {
		s.open(s.answer.header)
	}
}

// Flush does nothing: every event is passed on when it is complete.
func (s *eventSource) Flush() {}

// Write reads the lines of the stream.
func (s *eventSource) Write(payload []byte) (int, error) {
	if s.answer.status == 0 {
		s.WriteHeader(http.StatusOK)
	}

	if !s.opened {
		return s.answer.Write(payload)
	}

	for rest := payload; len(rest) > 0; {
		part, after, complete := bytes.Cut(rest, []byte("\n"))
		s.line = append(s.line, part...)

		if s.size += len(part); s.size > maxEventBytes {
			return 0, errCaptureLimit
		}

		if !complete {
			break
		}

		line := string(bytes.TrimSuffix(s.line, []byte("\r")))
		s.line, rest = s.line[:0], after

		if err := s.read(line); err != nil {
			return 0, err
		}
	}

	return len(payload), nil
}

// read takes one line; an empty one completes an event.
func (s *eventSource) read(line string) error {
	if line == "" {
		complete := s.pending
		s.pending, s.size = event{}, 0

		return s.joined.pass(s.owner, complete)
	}

	name, value, _ := strings.Cut(line, ":")
	value = strings.TrimPrefix(value, " ")

	switch name {
	case "":
		s.pending.comment = line
	case "event":
		s.pending.name = value
	case "id":
		s.pending.id, s.pending.hasID = value, true
	case "data":
		if s.pending.data != "" {
			value = s.pending.data + "\n" + value
		}

		s.pending.data = value
	}

	return nil
}
