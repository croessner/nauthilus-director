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
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxSessionBytes       = 1 << 20
	sessionServiceTimeout = 10 * time.Second
	headerContentLength   = "Content-Length"

	memberCapabilities    = "capabilities"
	memberAccounts        = "accounts"
	memberAccountCaps     = "accountCapabilities"
	memberPrimaryAccounts = "primaryAccounts"
	memberState           = "state"
	memberMaxCalls        = "maxCallsInRequest"
	memberMaxSize         = "maxSizeRequest"
)

// requestLimits are the core limits that every product applies to its part of a request.
var requestLimits = []string{memberMaxSize, "maxConcurrentRequests", memberMaxCalls, "maxObjectsInGet", "maxObjectsInSet"}

// document is a JSON object whose members are read only where needed.
type document map[string]json.RawMessage

// member reads a member that is itself an object; anything else is an empty one.
func (d document) member(name string) document {
	inner := document{}
	if json.Unmarshal(d[name], &inner) != nil || inner == nil {
		return document{}
	}

	return inner
}

// put writes a member.
func (d document) put(name string, value any) {
	if raw, err := encodeJSON(value); err == nil {
		d[name] = raw
	}
}

// serveSession joins the session resources of the primary and all services (RFC 8620 section 2).
func (h *Handler) serveSession(call *clientCall) {
	// This also ends the circle of a service that by mistake reads the mail store through here.
	if !h.reserve(call, &h.budget, int64(2*(1+len(call.products.all))*maxSessionBytes)) {
		return
	}

	// The timeout covers the body too: a stalled answer must not keep the placement.
	ctx, cancel := context.WithTimeout(call.request.Context(), h.config.Settings.Timeouts.BackendResponseHeader.Std())
	defer cancel()

	got, record := newCapture(maxSessionBytes), call.subRecord()
	got.fill(func() { h.toLead(call, call.sessionRequest(ctx), record, got) })

	session := readSession(got)
	if session == nil {
		call.record.setReason(cmp.Or(record.failure(), reasonUnavailable))
		h.passOn(call.writer, got)

		return
	}

	for index, other := range h.serviceSessions(call, call.products.all) {
		if call.products.leading() == nil {
			call.products.all[index].compareKeys(session, other)
		}

		session.join(call.products.all[index], other)
	}

	for _, owner := range call.products.denied {
		session.leaveOut(owner)
	}

	session.limitCalls()

	body, err := encodeJSON(session)
	if err != nil {
		call.record.setReason(reasonUnavailable)
		h.writeProblem(call.writer, http.StatusBadGateway, "session not joined")

		return
	}

	header := call.writer.Header()
	header.Set(headerContentType, contentTypeJSON)
	header.Set(headerNoSniff, headerNoSniffValue)
	header.Set(headerCacheControl, "no-cache, no-store, must-revalidate")
	header.Set(headerContentLength, strconv.Itoa(len(body)))
	call.writer.WriteHeader(http.StatusOK)

	if call.request.Method != http.MethodHead {
		_, _ = call.writer.Write(body)
	}
}

// sessionRequest derives a request for the whole session from any other request.
func (c *clientCall) sessionRequest(ctx context.Context) *http.Request {
	request := c.subRequest(ctx)
	request.Method = http.MethodGet

	if c.record.endpoint != endpointSession {
		request.URL.Path, request.URL.RawPath, request.URL.RawQuery = pathSession, "", ""
		request.Header.Del(headerContentType)
	}

	return request
}

// serviceSessions reads the sessions of services at once. One that gives none stays nil.
func (h *Handler) serviceSessions(call *clientCall, owners []*service) []document {
	ctx, cancel := context.WithTimeout(call.request.Context(), sessionServiceTimeout)
	defer cancel()

	sessions := make([]document, len(owners))

	var reading sync.WaitGroup

	for index, owner := range owners {
		reading.Go(func() {
			got := newCapture(maxSessionBytes)

			contain(func() {
				got.fill(func() {
					record := call.subRecord()
					record.endpoint = endpointSession

					h.toService(call, owner, call.sessionRequest(ctx), record, got, func() bool {
						sessions[index] = readSession(got)

						return sessions[index] != nil
					})
				})
			})

			owner.learn(sessions[index])
		})
	}

	reading.Wait()

	return sessions
}

// readSession returns nil for anything but a complete session resource.
func readSession(got *capture) document {
	var session document
	if !got.complete() || json.Unmarshal(got.body.Bytes(), &session) != nil || !isObject(session[memberCapabilities]) || !isObject(session[memberAccounts]) {
		return nil
	}

	return session
}

// join gives the capabilities of a service to it. A service without a session is left out, and the
// state then differs from the one of every API response, so that the client asks again.
func (d document) join(owner *service, other document) {
	d.joinAccounts(owner, other.member(memberAccounts))

	own, accounts, primary := d.member(memberCapabilities), d.member(memberAccounts), d.member(memberPrimaryAccounts)
	theirs, theirAccounts, theirPrimary := other.member(memberCapabilities), other.member(memberAccounts), other.member(memberPrimaryAccounts)

	for _, capability := range owner.capabilities {
		take(own, theirs, capability)
		take(primary, theirPrimary, capability)

		var id string
		if json.Unmarshal(primary[capability], &id) != nil || accounts[id] == nil {
			delete(primary, capability)
		}
	}

	for id := range accounts {
		account := accounts.member(id)
		capabilities := account.member(memberAccountCaps)
		offered := theirAccounts.member(id).member(memberAccountCaps)

		for _, capability := range owner.capabilities {
			take(capabilities, offered, capability)
		}

		account.put(memberAccountCaps, capabilities)
		accounts.put(id, account)
	}

	if other == nil {
		var state string

		_ = json.Unmarshal(d[memberState], &state)

		d.put(memberState, state+"!"+owner.name)
	} else {
		own.put(capabilityCore, smallestLimits(own.member(capabilityCore), theirs.member(capabilityCore)))
	}

	d.put(memberCapabilities, own)
	d.put(memberAccounts, accounts)
	d.put(memberPrimaryAccounts, primary)
}

// joinAccounts adds the accounts that only a service with a login of its own knows, such as one that shares calendars but
// no mail.
func (d document) joinAccounts(owner *service, theirs document) {
	if owner.protocol == "" {
		return
	}

	accounts := d.member(memberAccounts)

	for id := range theirs {
		account := theirs.member(id)
		offered, own := account.member(memberAccountCaps), document{}

		for _, capability := range owner.capabilities {
			take(own, offered, capability)
		}

		if accounts[id] == nil && len(own) > 0 {
			if owner.shares(typePrincipal) {
				take(own, offered, capabilityOwner)
			}

			account.put(memberAccountCaps, own)
			accounts.put(id, account)
		}
	}

	d.put(memberAccounts, accounts)
}

// leaveOut removes the capabilities of a service that the login is not good for.
func (d document) leaveOut(owner *service) {
	own, accounts, primary := d.member(memberCapabilities), d.member(memberAccounts), d.member(memberPrimaryAccounts)

	for _, capability := range owner.capabilities {
		delete(own, capability)
		delete(primary, capability)
	}

	for id := range accounts {
		account := accounts.member(id)
		capabilities := account.member(memberAccountCaps)

		for _, capability := range owner.capabilities {
			delete(capabilities, capability)
		}

		account.put(memberAccountCaps, capabilities)
		accounts.put(id, account)
	}

	d.put(memberCapabilities, own)
	d.put(memberAccounts, accounts)
	d.put(memberPrimaryAccounts, primary)
}

// take replaces a member by the one of another object, or removes it.
func take(to document, from document, name string) {
	delete(to, name)

	if value, ok := from[name]; ok {
		to[name] = value
	}
}

// smallestLimits keeps what every product accepts.
func smallestLimits(core document, other document) document {
	for _, name := range requestLimits {
		var ours, theirs int64
		if json.Unmarshal(other[name], &theirs) == nil && (json.Unmarshal(core[name], &ours) != nil || theirs < ours) {
			core[name] = other[name]
		}
	}

	return core
}

// limitCalls lowers the advertised number of calls to what the director divides.
func (d document) limitCalls() {
	own := d.member(memberCapabilities)
	core := own.member(capabilityCore)

	var calls int64
	if json.Unmarshal(core[memberMaxCalls], &calls) != nil || calls > maxDividedCalls {
		core.put(memberMaxCalls, maxDividedCalls)
	}

	own.put(capabilityCore, core)
	d.put(memberCapabilities, own)
}
