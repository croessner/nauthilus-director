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
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	typePrincipal         = "Principal"
	typeShareNotification = "ShareNotification"
	typePushSubscription  = "PushSubscription"
	methodAvailability    = "Principal/getAvailability"

	capabilityPrincipals   = "urn:ietf:params:jmap:principals"
	capabilityOwner        = "urn:ietf:params:jmap:principals:owner"
	capabilityAvailability = "urn:ietf:params:jmap:principals:availability"
	capabilityVAPID        = "urn:ietf:params:jmap:webpush-vapid"
	// capabilityJoined is an extension: with it, a new push subscription may name its ID, which JMAP leaves to the server.
	capabilityJoined = "https://nauthilus.org/ns/jmap/joined-subscriptions"

	verbGet          = "get"
	verbSet          = "set"
	verbQuery        = "query"
	verbChanges      = "changes"
	verbQueryChanges = "queryChanges"

	memberIDs            = "ids"
	memberList           = "list"
	memberNotFound       = "notFound"
	memberID             = "id"
	memberType           = "type"
	memberFilter         = "filter"
	memberSort           = "sort"
	memberProperties     = "properties"
	memberIfInState      = "ifInState"
	memberSinceState     = "sinceState"
	memberOldState       = "oldState"
	memberNewState       = "newState"
	memberMaxChanges     = "maxChanges"
	memberMoreChanges    = "hasMoreChanges"
	memberCreate         = "create"
	memberCreated        = "created"
	memberNotCreated     = "notCreated"
	memberUpdate         = "update"
	memberUpdated        = "updated"
	memberNotUpdated     = "notUpdated"
	memberDestroy        = "destroy"
	memberDestroyed      = "destroyed"
	memberNotDestroyed   = "notDestroyed"
	memberAccountID      = "accountId"
	memberTypes          = "types"
	memberExpires        = "expires"
	memberVerification   = "verificationCode"
	errorCannotCalculate = "cannotCalculateChanges"
	errorStateMismatch   = "stateMismatch"
	errorAnchorNotFound  = "anchorNotFound"
	errorUnsupportedSort = "unsupportedSort"
	errorUnsupported     = "unsupportedFilter"
	errorInvalidArgument = "invalidArguments"
	errorNoAccount       = "accountNotFound"
	errorRateLimit       = "rateLimit"
	memberName           = "name"
	memberEmail          = "email"

	jointStatePrefix = "nd1."
)

// shares reports whether a service has objects of a type besides the lead.
func (s *service) shares(dataType string) bool { return slices.Contains(s.sharedTypes, dataType) }

// sharesCapability reports whether a service has a capability besides the lead because of its shared types.
func (s *service) sharesCapability(capability string) bool {
	switch capability {
	case capabilityPrincipals:
		return s.shares(typePrincipal) || s.shares(typeShareNotification)
	case capabilityVAPID:
		return s.shares(typePushSubscription)
	default:
		return false
	}
}

// sharersOf returns the services that answer a call together with the lead. A client that names no capability of
// such a service in "using" sees the lead alone, as if there were no service. PushSubscription belongs to the core, so
// its calls do not tell for whom they are.
func (s *serviceSet) sharersOf(method string, using []string) []*service {
	dataType, verb, _ := strings.Cut(method, "/")

	switch dataType {
	case typePushSubscription:
		if verb != verbSet {
			return nil // the lead knows them all
		}
	case typePrincipal, typeShareNotification:
		if !slices.Contains([]string{verbGet, verbSet, verbQuery, verbChanges, verbQueryChanges}, verb) {
			return nil
		}
	default:
		return nil
	}

	// Without a mail store the service that leads answers alone.
	if s.leading() != nil {
		return nil
	}

	var sharers []*service

	for _, owner := range s.all {
		if owner.shares(dataType) && (dataType == typePushSubscription ||
			slices.ContainsFunc(using, func(capability string) bool { return s.byCapability[capability] == owner })) {
			sharers = append(sharers, owner)
		}
	}

	return sharers
}

// jointCall is a call that the lead and one or more services answer together.
type jointCall struct {
	*dividedRequest

	call    invocation
	args    document
	sharers []*service
	patches document        // the changes of subscriptions by their real IDs
	refused map[string]bool // subscriptions whose codes the lead does not know
}

// serveJoint answers one call for all products that have objects of its type.
func (d *dividedRequest) serveJoint(call runCall, sharers []*service) {
	j := &jointCall{dividedRequest: d, call: call.invocation, sharers: sharers}
	left := d.changes

	if !readOnly(call.name) {
		left -= 1 + len(sharers)
	}

	defer func() { d.changes = left }()

	if call.failure == "" && json.Unmarshal(call.args, &j.args) == nil {
		call.failure = j.wrongReference()
	}

	if call.failure != "" || j.args == nil {
		d.send(nil, []runCall{call})

		return
	}

	answer := j.answer()
	if !d.answered {
		answer.id = call.id
		d.responses = append(d.responses, answer)
	}
}

// wrongReference is the error for a result reference that is left, if there is one. What could be replaced is replaced,
// and the parts of a joined call know nothing of other calls.
func (j *jointCall) wrongReference() string {
	failure := ""

	for name := range j.args {
		plain, isReference := strings.CutPrefix(name, "#")
		if !isReference {
			continue
		}

		if _, both := j.args[plain]; both {
			return errorInvalidArgument // RFC 8620 section 3.7
		}

		failure = errorInvalidResultReference
	}

	return failure
}

// answer joins what the products answer.
func (j *jointCall) answer() invocation {
	dataType, verb, _ := strings.Cut(j.call.name, "/")
	if dataType == typePushSubscription {
		return j.setSubscriptions()
	}

	switch verb {
	case verbGet:
		return j.get()
	case verbQuery:
		return j.query()
	case verbChanges:
		return j.changes()
	case verbSet:
		return j.set()
	default: // queryChanges
		return j.refusal(errorCannotCalculate)
	}
}

// ask sends calls to one product and returns one response for each, nothing if the client has its answer already.
func (j *jointCall) ask(owner *service, calls ...invocation) []invocation {
	run := make([]runCall, len(calls))
	for index, call := range calls {
		run[index].invocation = call
	}

	before := len(j.responses)
	j.send(owner, run)

	answers := slices.Clone(j.responses[before:])
	j.responses = j.responses[:before]

	if j.answered {
		return nil
	}

	return answers
}

// askWith asks one product with other arguments and returns the arguments of its response. A method error is returned
// instead of them.
func (j *jointCall) askWith(owner *service, args document) (document, *invocation) {
	raw, err := encodeJSON(args)
	if err != nil {
		return nil, new(methodError(errorServerFail, j.call.id))
	}

	answers := j.ask(owner, invocation{name: j.call.name, args: raw, id: "0"})
	if len(answers) == 0 {
		return nil, &invocation{}
	}

	return readAnswer(answers[0], j.call.name)
}

// readAnswer returns the arguments of a response, or the method error that it is.
func readAnswer(answer invocation, name string) (document, *invocation) {
	var args document
	if answer.name != name || json.Unmarshal(answer.args, &args) != nil {
		if answer.name != nameError {
			answer = methodError(errorServerFail, answer.id)
		}

		return nil, &answer
	}

	return args, nil
}

// kindOf names the type of a method error.
func kindOf(failure *invocation) string {
	var problem struct {
		Type string `json:"type"`
	}

	_ = json.Unmarshal(failure.args, &problem)

	return problem.Type
}

// refusal is a method error of the director itself. The lead still learns of the request, because it checks "using" and
// knows the state of the session.
func (j *jointCall) refusal(kind string) invocation {
	if !j.started && j.state == "" {
		j.preflight()
	}

	return methodError(kind, j.call.id)
}

// reply is the joined response.
func (j *jointCall) reply(args document) invocation {
	raw, err := encodeJSON(args)
	if err != nil {
		return methodError(errorServerFail, j.call.id)
	}

	return invocation{name: j.call.name, args: raw, id: j.call.id}
}

// products are the lead and the sharers.
func (j *jointCall) products() []*service { return append([]*service{nil}, j.sharers...) }

// text decodes a string, empty if it is none.
func (d document) text(name string) (value string) {
	_ = json.Unmarshal(d[name], &value)

	return value
}

// texts decodes a list of strings.
func (d document) texts(name string) (values []string) {
	_ = json.Unmarshal(d[name], &values)

	return values
}

// isNull reports a value that is null or not there.
func isNull(raw json.RawMessage) bool { return len(raw) == 0 || bytes.Equal(raw, []byte("null")) }

// states are those of the products by their names, empty if the product does not have the account. Together they are the
// state of a joined type.
type states map[string]string

// String encodes the states to one.
func (s states) String() string {
	raw, err := encodeJSON(s)
	if err != nil {
		return jointStatePrefix
	}

	return jointStatePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// readStates divides a joined state. It fails if the state does not have one for every product.
func (j *jointCall) readStates(joined string) (states, bool) {
	encoded, ok := strings.CutPrefix(joined, jointStatePrefix)
	if !ok {
		return nil, false
	}

	var each states

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(raw, &each) != nil {
		return nil, false
	}

	for _, owner := range j.products() {
		if _, ok := each[productName(owner)]; !ok {
			return nil, false
		}
	}

	return each, true
}

// fill completes an object with what another product knows of it. What both know stays as it is.
func fill(object document, more document) {
	for name, value := range more {
		switch have := object[name]; {
		case isNull(have):
			object[name] = value
		case isObject(have) && isObject(value):
			inner := object.member(name)
			fill(inner, more.member(name))
			object.put(name, inner)
		}
	}
}

// named reports whether an object has a name that says more than its ID and its address.
func (d document) named() bool {
	name := d.text(memberName)

	return name != "" && !strings.EqualFold(name, d.text(memberID)) && !strings.EqualFold(name, d.text(memberEmail))
}

// objects is a list of objects by ID in the order in which they came.
type objects struct {
	order []string
	byID  map[string]document
}

// add takes the objects of a list. Of an ID that is there already it only takes what is missing.
func (o *objects) add(list json.RawMessage) {
	var more []document

	_ = json.Unmarshal(list, &more)

	for _, object := range more {
		id := object.text(memberID)
		if have := o.byID[id]; have != nil {
			if object.named() && !have.named() {
				have[memberName] = object[memberName]
			}

			fill(have, object)

			continue
		}

		o.byID[id] = object
		o.order = append(o.order, id)
	}
}

// list returns the objects in order.
func (o *objects) list() []document {
	all := make([]document, 0, len(o.order))
	for _, id := range o.order {
		all = append(all, o.byID[id])
	}

	return all
}

// gather asks every product. args gets whether a product has answered already, and keep gets each answer. A product that
// does not have the account has no objects; if none has it, that is the answer.
func (j *jointCall) gather(args func(owner *service, first bool) document, keep func(owner *service, part document)) *invocation {
	var none *invocation

	first := true

	for _, owner := range j.products() {
		part, failure := j.askWith(owner, args(owner, first))

		switch {
		case failure == nil:
			keep(owner, part)

			first = false
		case kindOf(failure) == errorNoAccount:
			none = failure
		default:
			return failure
		}
	}

	if first {
		return none
	}

	return nil
}

// newStates has no state for any product, as if none had the account.
func (j *jointCall) newStates() states {
	each := states{}
	for _, owner := range j.products() {
		each[productName(owner)] = ""
	}

	return each
}

// get joins the objects that the products have.
func (j *jointCall) get() invocation {
	parts, failure := j.getParts()
	if failure != nil {
		return *failure
	}

	all, each := &objects{byID: map[string]document{}}, j.newStates()

	var out document

	for index, owner := range j.products() {
		part := parts[index]
		if part == nil {
			continue
		}

		if out == nil {
			out = part
		}

		all.add(part[memberList])

		each[productName(owner)] = part.text(memberState)
	}

	missing := out.texts(memberNotFound)
	if asked := j.args.texts(memberIDs); len(asked) > 0 {
		missing = asked
	}

	out.put(memberList, all.list())
	out.put(memberNotFound, slices.DeleteFunc(append([]string{}, missing...), func(id string) bool { return all.byID[id] != nil }))
	out.put(memberState, each.String())

	return j.reply(out)
}

// getParts returns the answer of each product, nothing for one without the account. A product may refuse to look for so
// many objects that it does not know. Then it gets asked for those that no other product has.
func (j *jointCall) getParts() ([]document, *invocation) {
	products := j.products()
	parts, refused := make([]document, len(products)), make([]*invocation, len(products))
	missing := j.args.texts(memberIDs)

	var none *invocation

	found := false

	for index, owner := range products {
		part, failure := j.askWith(owner, j.args)

		switch {
		case failure == nil:
			parts[index], found = part, true
			missing = without(missing, part)
		case kindOf(failure) == errorNoAccount:
			none = failure
		case len(missing) > 0 && slices.Contains([]string{errorRequestTooLarge, errorRateLimit}, kindOf(failure)):
			refused[index] = failure
		default:
			return nil, failure
		}
	}

	for index, failure := range refused {
		if failure == nil {
			continue
		}

		part, failure := j.getRest(products[index], &missing)
		if failure != nil {
			return nil, failure
		}

		parts[index], found = part, true
	}

	if !found {
		return nil, none
	}

	return parts, nil
}

// getRest asks a product for the objects that it shows anyway, and by their IDs only for those that are still missing.
func (j *jointCall) getRest(owner *service, missing *[]string) (document, *invocation) {
	args := maps.Clone(j.args)
	args.put(memberIDs, nil)

	part, failure := j.askWith(owner, args)
	if failure != nil {
		return nil, failure
	}

	wanted := j.args.texts(memberIDs)
	list := slices.DeleteFunc(part.list(), func(object document) bool { return !slices.Contains(wanted, object.text(memberID)) })
	part.put(memberList, list)

	if *missing = without(*missing, part); len(*missing) == 0 {
		return part, nil
	}

	args.put(memberIDs, *missing)

	rest, failure := j.askWith(owner, args)
	if failure != nil {
		return nil, failure
	}

	*missing = without(*missing, rest)

	rest.put(memberList, append(list, rest.list()...))

	return rest, nil
}

// list decodes the objects of an answer.
func (d document) list() (all []document) {
	_ = json.Unmarshal(d[memberList], &all)

	return all
}

// without returns the IDs that an answer has no object for.
func without(ids []string, part document) []string {
	found := map[string]bool{}
	for _, object := range part.list() {
		found[object.text(memberID)] = true
	}

	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return found[id] })
}

// fate is what the products say about an object that changed.
type fate struct {
	created, has int // how many products created it, and how many have it now
	ended        bool
}

// kind is that of the change of the joined object: an object that another product still has is not gone, and one that
// another product had before is not new.
func (f *fate) kind() string {
	switch {
	case f.created == 0 && !f.ended, f.has > 0 && (f.ended || f.has > f.created):
		return memberUpdated
	case f.has > 0:
		return memberCreated
	case f.ended:
		return memberDestroyed
	default:
		return "" // it came and went
	}
}

// changeList is what changed at the products.
type changeList struct {
	order []string
	fates map[string]*fate
}

// add takes the answer of one product.
func (c *changeList) add(part document) {
	for _, kind := range []string{memberCreated, memberUpdated, memberDestroyed} {
		for _, id := range part.texts(kind) {
			f := c.fates[id]
			if f == nil {
				f = &fate{}
				c.fates[id] = f
				c.order = append(c.order, id)
			}

			switch kind {
			case memberCreated:
				f.created++
			case memberDestroyed:
				f.ended = true
			}
		}
	}
}

// changes joins the changes since a state that names one of each product. Because an object may be one of several
// products, only all changes together tell what happened to it. So what does not fit into one answer is not calculated.
func (j *jointCall) changes() invocation {
	since, ok := j.readStates(j.args.text(memberSinceState))
	if !ok {
		return j.refusal(errorCannotCalculate)
	}

	var most *int64
	if raw := j.args[memberMaxChanges]; !isNull(raw) && (json.Unmarshal(raw, &most) != nil || *most < 1) {
		return j.refusal(errorInvalidArgument)
	}

	list := &changeList{fates: map[string]*fate{}}

	for _, owner := range j.products() {
		if failure := j.changesOf(owner, since, list); failure != nil {
			return *failure
		}
	}

	if failure := j.findOut(list); failure != nil {
		return *failure
	}

	ids, count := map[string][]string{memberCreated: {}, memberUpdated: {}, memberDestroyed: {}}, int64(0)

	for _, id := range list.order {
		if kind := list.fates[id].kind(); kind != "" {
			ids[kind] = append(ids[kind], id)
			count++
		}
	}

	if most != nil && count > *most {
		return j.refusal(errorCannotCalculate)
	}

	out := document{memberAccountID: j.args[memberAccountID], memberOldState: j.args[memberSinceState]}
	for kind, all := range ids {
		out.put(kind, all)
	}

	out.put(memberNewState, since.String())
	out.put(memberMoreChanges, false)

	return j.reply(out)
}

// changesOf adds the changes of one product and notes its new state.
func (j *jointCall) changesOf(owner *service, since states, list *changeList) *invocation {
	state := since[productName(owner)]
	if state == "" {
		return j.stillAbsent(owner)
	}

	args := document{memberAccountID: j.args[memberAccountID]}
	args.put(memberSinceState, state)

	part, failure := j.askWith(owner, args)

	switch {
	case failure != nil && kindOf(failure) == errorNoAccount, failure == nil && string(part[memberMoreChanges]) == "true":
		return new(j.refusal(errorCannotCalculate))
	case failure != nil:
		return failure
	}

	list.add(part)

	since[productName(owner)] = part.text(memberNewState)

	return nil
}

// stillAbsent fails if a product that did not have the account has it now, because all its objects are new then.
func (j *jointCall) stillAbsent(owner *service) *invocation {
	args := document{memberAccountID: j.args[memberAccountID]}
	args.put(memberIDs, []string{})

	switch _, failure := j.reading().askWith(owner, args); {
	case failure == nil:
		return new(j.refusal(errorCannotCalculate))
	case kindOf(failure) == errorNoAccount:
		return nil
	default:
		return failure
	}
}

// reading is a call that gets objects of the same type.
func (j *jointCall) reading() *jointCall {
	dataType, _, _ := strings.Cut(j.call.name, "/")
	read := *j
	read.call.name = dataType + "/" + verbGet

	return &read
}

// findOut asks which products have the objects that are new or gone at one of them.
func (j *jointCall) findOut(list *changeList) *invocation {
	ids := slices.DeleteFunc(slices.Clone(list.order), func(id string) bool { return list.fates[id].created == 0 && !list.fates[id].ended })
	if len(ids) == 0 {
		return nil
	}

	args := document{memberAccountID: j.args[memberAccountID]}
	args.put(memberIDs, ids)
	args.put(memberProperties, []string{memberID})

	failure := j.reading().gather(func(*service, bool) document { return args }, func(_ *service, part document) {
		found := &objects{byID: map[string]document{}}
		found.add(part[memberList])

		for _, id := range found.order {
			if f := list.fates[id]; f != nil {
				f.has++
			}
		}
	})
	if failure != nil && slices.Contains([]string{errorNoAccount, errorRequestTooLarge}, kindOf(failure)) {
		return new(j.refusal(errorCannotCalculate))
	}

	return failure
}

// set gives the first product the whole call and the others what is to be destroyed, because nobody can tell to whom an ID
// belongs.
func (j *jointCall) set() invocation {
	expected := states{}

	if raw := j.args[memberIfInState]; !isNull(raw) {
		var ok bool
		if expected, ok = j.readStates(j.args.text(memberIfInState)); !ok {
			return j.refusal(errorStateMismatch)
		}
	}

	var out document

	before, after := j.newStates(), j.newStates()
	known := true // whether all products know their old state

	failure := j.gather(func(owner *service, first bool) document {
		return j.setArguments(expected[productName(owner)], first)
	}, func(owner *service, part document) {
		if out == nil {
			out = part
		} else {
			out.addDestroyed(part)
		}

		known = known && !isNull(part[memberOldState])
		before[productName(owner)], after[productName(owner)] = part.text(memberOldState), part.text(memberNewState)
	})

	if failure != nil && out.changed() {
		return methodError(errorServerPartialFail, j.call.id)
	}

	if failure != nil {
		return *failure
	}

	if out[memberOldState] = json.RawMessage("null"); known {
		out.put(memberOldState, before.String())
	}

	out.put(memberNewState, after.String())

	return j.reply(out)
}

// changed reports whether the answer to a set call names a change.
func (d document) changed() bool {
	return len(d.texts(memberDestroyed)) > 0 || len(d.member(memberCreated)) > 0 || len(d.member(memberUpdated)) > 0
}

// setArguments is the part of a set call for one product.
func (j *jointCall) setArguments(state string, first bool) document {
	names := []string{memberAccountID, memberDestroy}
	if first {
		names = append(names, memberCreate, memberUpdate)
	}

	args := document{}

	for _, name := range names {
		if value, ok := j.args[name]; ok {
			args[name] = value
		}
	}

	if state != "" {
		args.put(memberIfInState, state)
	}

	return args
}

// addDestroyed adds what another product destroyed. Of an object that nobody destroyed the answer of the product that
// has it counts.
func (d document) addDestroyed(more document) {
	done, failed := append([]string{}, d.texts(memberDestroyed)...), d.member(memberNotDestroyed)

	for _, id := range more.texts(memberDestroyed) {
		if !slices.Contains(done, id) {
			done = append(done, id)
		}

		delete(failed, id)
	}

	others := more.member(memberNotDestroyed)
	for id := range others {
		if failed.member(id).text(memberType) == memberNotFound {
			failed[id] = others[id]
		}
	}

	if d[memberDestroyed] = json.RawMessage("null"); len(done) > 0 {
		d.put(memberDestroyed, done)
	}

	d.putOrNull(memberNotDestroyed, failed)
}

// putOrNull sets an object that is null when it is empty.
func (d document) putOrNull(name string, value document) {
	if d[name] = json.RawMessage("null"); len(value) > 0 {
		d.put(name, value)
	}
}

// earliest is the earlier one of two times, the first if one cannot be read.
func earliest(first json.RawMessage, second json.RawMessage) json.RawMessage {
	if isNull(first) {
		return second
	}

	var a, b time.Time
	if json.Unmarshal(first, &a) != nil || json.Unmarshal(second, &b) != nil || b.IsZero() || !b.Before(a) {
		return first
	}

	return second
}
