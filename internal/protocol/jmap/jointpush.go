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
	"log/slog"
	"maps"
	"slices"
	"strings"
)

// A push subscription exists at the lead and, with the same ID, at each service that shares the type, whatever types the
// client wants now, because it may change them. Each product sends its own verification code, and the client confirms each one with the same ID. The lead decides: what a
// service does not take only means that no news come from it, which the expiry of seven days at most repairs.

// memberServerKey names a product to push services (RFC 9749).
const memberServerKey = "applicationServerKey"

// tells reports whether a service sends news of a type.
func (s *serviceSet) tells(owner *service, dataType string) bool {
	return s.byDataType[dataType] == owner || owner != nil && owner.shares(dataType)
}

// follow asks a service for something that the client gets an answer to without it as well.
func (j *jointCall) follow(owner *service, args document) (document, *invocation) {
	j.hurry = true
	defer func() { j.hurry = false }()

	return j.askWith(owner, args)
}

// setSubscriptions makes the changes at the lead first and then at the services.
func (j *jointCall) setSubscriptions() invocation {
	j.refused = map[string]bool{}

	out, failure := j.askWith(nil, j.args)
	if failure != nil {
		return *failure
	}

	j.patches = j.args.member(memberUpdate).resolved(out.member(memberCreated))

	if len(out.member(memberCreated)) > 0 {
		j.handler.learnKeys(j.dividedRequest.call, j.sharers)
	}

	for _, owner := range j.sharers {
		args := j.subscriptionsAt(owner, out)
		if len(args) == 0 {
			continue
		}

		part, failure := j.follow(owner, args)
		if failure == nil {
			j.adopt(out, part)

			if failure = j.catchUp(out, part); failure != nil {
				return *failure
			}

			j.endLost(out, part)
		}
	}

	return j.reply(out)
}

// catchUp changes at the lead what came along with the code of a service, because the lead refused all of it.
func (j *jointCall) catchUp(out document, part document) *invocation {
	confirmed, update := part.member(memberUpdated), document{}

	for id := range confirmed {
		if rest := withoutCode(j.patches.member(id)); j.refused[id] && len(rest) > 0 {
			update.put(id, rest)
		}
	}

	if len(update) == 0 {
		return nil
	}

	args := document{}
	args.put(memberUpdate, update)

	late, failure := j.askWith(nil, args)
	if failure != nil {
		return new(methodError(errorServerPartialFail, j.call.id))
	}

	updated, refused := out.member(memberUpdated), out.member(memberNotUpdated)

	for id := range update {
		if problem := late.member(memberNotUpdated)[id]; problem != nil {
			refused[id] = problem

			delete(updated, id)

			continue
		}

		if expires := late.member(memberUpdated).member(id)[memberExpires]; !isNull(expires) {
			object := updated.member(id)
			object[memberExpires] = earliest(expires, object[memberExpires])
			updated.put(id, object)
		}
	}

	out.putOrNull(memberUpdated, updated)
	out.putOrNull(memberNotUpdated, refused)

	return nil
}

// endLost ends what a client wants to last longer if the service does not have it, because it could not take it once or
// gave up. The client then makes a new subscription, which the service gets as well.
func (j *jointCall) endLost(out document, part document) {
	lost, updated, refused := []string{}, out.member(memberUpdated), out.member(memberNotUpdated)

	for id := range part.member(memberNotUpdated) {
		patch := j.patches.member(id)
		_, taken := updated[id]
		_, hasCode := patch[memberVerification]

		if taken && !hasCode && !isNull(patch[memberExpires]) && part.member(memberNotUpdated).member(id).text(memberType) == memberNotFound {
			lost = append(lost, id)
		}
	}

	if len(lost) == 0 {
		return
	}

	args := document{}
	args.put(memberDestroy, lost)

	ended, failure := j.askWith(nil, args)
	if failure != nil {
		return // it goes on without the service
	}

	for _, id := range ended.texts(memberDestroyed) {
		refused.put(id, map[string]string{memberType: memberNotFound})
		delete(updated, id)
	}

	out.putOrNull(memberUpdated, updated)
	out.putOrNull(memberNotUpdated, refused)
}

// resolved returns changes by the real IDs, also those of what the same call creates.
func (d document) resolved(created document) document {
	all := document{}

	for id, patch := range d {
		if name, isNew := strings.CutPrefix(id, "#"); isNew {
			if id = created.member(name).text(memberID); id == "" {
				continue
			}
		}

		all[id] = patch
	}

	return all
}

// withoutCode is what a change does besides confirming the subscription.
func withoutCode(patch document) document {
	rest := maps.Clone(patch)
	delete(rest, memberVerification)

	return rest
}

// subscriptionsAt is what a service has to change after the lead has answered.
func (j *jointCall) subscriptionsAt(owner *service, done document) document {
	args := document{}

	if create := j.createdAt(done.member(memberCreated)); len(create) > 0 && owner.pushKey.Load() != keyDiffers {
		args.put(memberCreate, create)
	}

	if update := j.updatedAt(done.member(memberUpdated), done.member(memberNotUpdated)); len(update) > 0 {
		args.put(memberUpdate, update)
	}

	if destroy := j.args[memberDestroy]; !isNull(destroy) && !bytes.Equal(destroy, []byte("[]")) {
		args[memberDestroy] = destroy
	}

	return args
}

// createdAt is what the client creates, as the lead has created it.
func (j *jointCall) createdAt(created document) document {
	wanted, create := j.args.member(memberCreate), document{}

	for name := range created {
		object, done := wanted.member(name), created.member(name)

		// The lead may have shortened the life. It says nothing if it took what was asked for.
		if expires := done[memberExpires]; !isNull(expires) {
			object[memberExpires] = expires
		}

		object[memberID] = done[memberID]
		create.put(name, object)
	}

	return create
}

// updatedAt is what the lead has changed as well, without its own codes, and the changes with codes that are not its own.
func (j *jointCall) updatedAt(changed document, refused document) document {
	update := document{}

	for id := range j.patches {
		patch := j.patches.member(id)
		_, taken := changed[id]
		_, hasCode := patch[memberVerification]

		switch rest := withoutCode(patch); {
		case taken && (len(rest) > 0 || !hasCode):
			update.put(id, rest)
		case !taken && hasCode && refused.member(id).text(memberType) != memberNotFound:
			update.put(id, patch)
			j.refused[id] = true
		}
	}

	return update
}

// adopt joins what a service did to the answer of the lead.
func (j *jointCall) adopt(out document, part document) {
	created, theirs := out.member(memberCreated), part.member(memberCreated)
	for name := range theirs {
		object, expires := created.member(name), theirs.member(name)[memberExpires]
		if isNull(expires) {
			continue
		}

		// What the client asked for counts if the lead did not name another end.
		asked := object[memberExpires]
		if isNull(asked) {
			asked = j.args.member(memberCreate).member(name)[memberExpires]
		}

		object[memberExpires] = earliest(asked, expires)
		created.put(name, object)
	}

	if len(created) > 0 {
		out.put(memberCreated, created)
	}

	// A code is that of one product, so the others do not know it.
	updated, refused, confirmed := out.member(memberUpdated), out.member(memberNotUpdated), part.member(memberUpdated)
	for id := range confirmed {
		if refused[id] != nil {
			updated[id] = confirmed[id]
			delete(refused, id)
		} else if expires := confirmed.member(id)[memberExpires]; !isNull(expires) {
			object := updated.member(id)

			// What the client asked for counts if the lead did not name another end.
			asked := object[memberExpires]
			if asked == nil {
				asked = j.patches.member(id)[memberExpires]
			}

			object[memberExpires] = earliest(asked, expires)
			updated.put(id, object)
		}
	}

	if len(confirmed) > 0 {
		out.put(memberUpdated, updated)
		out.putOrNull(memberNotUpdated, refused)
	}

	if !isNull(out[memberDestroyed]) || !isNull(out[memberNotDestroyed]) {
		out.addDestroyed(part)
	}
}

// How the push key of a service compares to that of the lead. At first it is not known.
const (
	keySame int32 = iota + 1
	keyDiffers
)

// learnKeys reads the sessions of the lead and of services whose push keys were not compared yet.
func (h *Handler) learnKeys(call *clientCall, owners []*service) {
	owners = slices.DeleteFunc(slices.Clone(owners), func(owner *service) bool { return owner.pushKey.Load() != 0 })
	if len(owners) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(call.request.Context(), sessionServiceTimeout)
	defer cancel()

	got, record := newCapture(maxSessionBytes), call.subRecord()
	record.endpoint = endpointSession

	got.fill(func() { h.toLead(call, call.sessionRequest(ctx), record, got) })

	if lead := readSession(got); lead != nil {
		for index, own := range h.serviceSessions(call, owners) {
			owners[index].compareKeys(lead, own)
		}
	}
}

// compareKeys notes whether a service names another key to push services than the lead. A program can subscribe with one
// key only (RFC 9749), so nothing that such a service sends would arrive.
func (s *service) compareKeys(lead document, own document) {
	if !s.shares(typePushSubscription) || own == nil {
		return
	}

	theirs, ours := own.member(memberCapabilities).member(capabilityVAPID), lead.member(memberCapabilities).member(capabilityVAPID)
	differs := theirs.text(memberServerKey) != ours.text(memberServerKey)

	now := keySame
	if differs {
		now = keyDiffers
	}

	if s.pushKey.Swap(now) != now && differs {
		slog.Warn("jmap service has another push key than the mail store and gets no subscriptions", "service", s.name)
	}
}
