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
	"log/slog"
	"maps"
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

// getSubscriptions answers with the subscriptions of the lead. They end when the first product ends them.
func (j *jointCall) getSubscriptions() invocation {
	out, failure := j.askWith(nil, j.args)
	if failure != nil {
		return *failure
	}

	all := &objects{byID: map[string]document{}}
	all.add(out[memberList])

	for _, owner := range j.sharers {
		part, failure := j.follow(owner, j.args)
		if failure != nil {
			continue
		}

		theirs := &objects{byID: map[string]document{}}
		theirs.add(part[memberList])

		for id, object := range theirs.byID {
			if have := all.byID[id]; have != nil && have[memberExpires] != nil {
				have[memberExpires] = earliest(have[memberExpires], object[memberExpires])
			}
		}
	}

	out.put(memberList, all.list())

	return j.reply(out)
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
		}
	}

	return j.reply(out)
}

// catchUp changes at the lead what came along with the code of a service, because the lead refused all of it.
func (j *jointCall) catchUp(out document, part document) *invocation {
	patches, confirmed, update := j.args.member(memberUpdate), part.member(memberUpdated), document{}

	for id := range confirmed {
		if rest := withoutCode(patches.member(id)); j.refused[id] && len(rest) > 0 {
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

// withoutCode is what a change does besides confirming the subscription.
func withoutCode(patch document) document {
	rest := maps.Clone(patch)
	delete(rest, memberVerification)

	return rest
}

// subscriptionsAt is what a service has to change after the lead has answered.
func (j *jointCall) subscriptionsAt(owner *service, done document) document {
	args := document{}

	if create := j.createdAt(done.member(memberCreated)); len(create) > 0 && !owner.otherKey.Load() {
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
	patches, update := j.args.member(memberUpdate), document{}

	for id := range patches {
		patch := patches.member(id)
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
				asked = j.args.member(memberUpdate).member(id)[memberExpires]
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

// compareKeys notes whether a service names another key to push services than the lead. A program can subscribe with one
// key only (RFC 9749), so nothing that such a service sends would arrive.
func (s *service) compareKeys(lead document, own document) {
	if !s.shares(typePushSubscription) || own == nil {
		return
	}

	theirs, ours := own.member(memberCapabilities).member(capabilityVAPID), lead.member(memberCapabilities).member(capabilityVAPID)
	differs := theirs.text(memberServerKey) != ours.text(memberServerKey)

	if s.otherKey.Swap(differs) != differs && differs {
		slog.Warn("jmap service has another push key than the mail store and gets no subscriptions", "service", s.name)
	}
}
