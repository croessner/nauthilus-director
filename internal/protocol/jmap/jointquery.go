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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
)

const (
	memberQueryState = "queryState"
	collationOctet   = "i;octet"

	// maxQueryParts limits how often one product is asked for more of a result.
	maxQueryParts = 50
)

// collations are the orders of text that the director can compare by (RFC 4790 and RFC 5051), the first by default.
var collations = []string{"", "i;ascii-casemap", "i;unicode-casemap", collationOctet}

// comparator is one element of the argument "sort" (RFC 8620 section 5.5).
type comparator struct {
	Property    string `json:"property"`
	IsAscending *bool  `json:"isAscending"`
	Collation   string `json:"collation"`
}

// window is the part of a result that a client wants.
type window struct {
	Position int64   `json:"position"`
	Anchor   *string `json:"anchor"`
	Offset   int64   `json:"anchorOffset"`
	Limit    *int64  `json:"limit"`
	Total    bool    `json:"calculateTotal"`
}

// query joins the results of all products. Each gives all it has, because the part that the client wants is one of the
// joined result.
func (j *jointCall) query() invocation {
	var (
		want  window
		order []comparator
	)

	raw, err := encodeJSON(j.args)
	if err != nil || json.Unmarshal(raw, &want) != nil || want.Limit != nil && *want.Limit < 0 ||
		!isNull(j.args[memberSort]) && json.Unmarshal(j.args[memberSort], &order) != nil {
		return j.refusal(errorInvalidArgument)
	}

	if slices.ContainsFunc(order, func(by comparator) bool { return !slices.Contains(collations, by.Collation) }) {
		return j.refusal(errorUnsupportedSort)
	}

	all, failure := j.searchAll(order)
	if failure != nil {
		return *failure
	}

	slices.SortStableFunc(all.order, func(a string, b string) int { return compareObjects(all.byID[a], all.byID[b], order) })

	start, ok := want.start(all.order)
	if !ok {
		return methodError(errorAnchorNotFound, j.call.id)
	}

	ids := all.order[start:]
	if want.Limit != nil && int64(len(ids)) > *want.Limit {
		ids = ids[:*want.Limit]
	}

	out := document{memberAccountID: j.args[memberAccountID]}
	out.put(memberQueryState, stateOf(all.order))
	out.put("canCalculateChanges", false)
	out.put("position", start)
	out.put(memberIDs, append([]string{}, ids...))

	if want.Total {
		out.put("total", len(all.order))
	}

	return j.reply(out)
}

// searchAll unites the results of all products. A condition that a product does not know is true for none of its objects.
func (j *jointCall) searchAll(order []comparator) (*objects, *invocation) {
	all := &objects{byID: map[string]document{}}

	var refused *invocation

	found := false

	for _, owner := range j.products() {
		failure := j.search(owner, order, all)

		switch {
		case failure == nil:
			found = true
		case slices.Contains([]string{errorUnsupported, errorNoAccount}, kindOf(failure)):
			refused = failure
		default:
			return nil, failure
		}
	}

	if !found {
		return nil, refused
	}

	return all, nil
}

// searchCalls are the query for one product from a position on and, if the result has to be put in order, a call for the
// properties to sort by.
func (j *jointCall) searchCalls(order []comparator, position int) ([]invocation, error) {
	args := document{memberAccountID: j.args[memberAccountID]}
	if position > 0 {
		args.put("position", position)
	}

	// The director puts the joined result in order, so a product need not be able to.
	if filter, ok := j.args[memberFilter]; ok {
		args[memberFilter] = filter
	}

	raw, err := encodeJSON(args)

	calls := []invocation{{name: j.call.name, args: raw, id: "0"}}
	if len(order) == 0 || err != nil {
		return calls, err
	}

	properties := []string{memberID}
	for _, by := range order {
		properties = append(properties, by.Property)
	}

	get := document{memberAccountID: j.args[memberAccountID]}
	get.put(memberProperties, properties)
	get.put("#"+memberIDs, resultReference{ResultOf: "0", Name: j.call.name, Path: "/" + memberIDs})

	raw, err = encodeJSON(get)

	return append(calls, invocation{name: strings.TrimSuffix(j.call.name, verbQuery) + verbGet, args: raw, id: "1"}), err
}

// search asks one product for its whole result and adds it. A product may give less at once than there is; then it names
// its limit.
func (j *jointCall) search(owner *service, order []comparator, all *objects) *invocation {
	state := ""

	for position, parts := 0, 0; parts < maxQueryParts; parts++ {
		part, failure := j.searchFrom(owner, order, position, all)
		if failure != nil {
			return failure
		}

		if parts > 0 && part.text(memberQueryState) != state {
			break // the result changed in the meantime
		}

		count := len(part.texts(memberIDs))
		if count == 0 || isNull(part["limit"]) {
			return nil
		}

		state = part.text(memberQueryState)
		position += count
	}

	return new(methodError(errorServerUnavailable, j.call.id))
}

// searchFrom adds the part of a result that begins at a position.
func (j *jointCall) searchFrom(owner *service, order []comparator, position int, all *objects) (document, *invocation) {
	calls, err := j.searchCalls(order, position)
	if err != nil {
		return nil, new(methodError(errorServerFail, j.call.id))
	}

	answers := j.ask(owner, calls...)
	if len(answers) == 0 {
		return nil, &invocation{}
	}

	part, failure := readAnswer(answers[0], j.call.name)
	if failure != nil {
		return nil, failure
	}

	if len(calls) > 1 {
		// More objects than a product gives at once cannot be put in order.
		values, failure := readAnswer(answers[len(answers)-1], calls[1].name)
		if failure != nil {
			return nil, new(methodError(errorUnsupportedSort, j.call.id))
		}

		all.add(values[memberList])
	} else {
		all.addIDs(part.texts(memberIDs))
	}

	return part, nil
}

// addIDs takes objects of which only the IDs are known.
func (o *objects) addIDs(ids []string) {
	for _, id := range ids {
		if o.byID[id] == nil {
			o.byID[id] = document{}
			o.order = append(o.order, id)
		}
	}
}

// stateOf is the state of a joined result. It changes with the objects and with their order, which can change although no
// product sees a difference in its own part.
func stateOf(ids []string) string {
	sum := sha256.New()
	for _, id := range ids {
		sum.Write([]byte(id + "\n")) // no ID contains a line end (RFC 8620 section 1.2)
	}

	return base64.RawURLEncoding.EncodeToString(sum.Sum(nil)[:16])
}

// compareObjects compares two objects by the text of their properties.
func compareObjects(a document, b document, order []comparator) int {
	for _, by := range order {
		first, second := a.text(by.Property), b.text(by.Property)
		if by.Collation != collationOctet {
			first, second = strings.ToLower(first), strings.ToLower(second)
		}

		result := cmp.Compare(first, second)
		if by.IsAscending != nil && !*by.IsAscending {
			result = -result
		}

		if result != 0 {
			return result
		}
	}

	return 0
}

// start is the index of the first wanted result (RFC 8620 section 5.5), or false if the anchor is not there.
func (w window) start(ids []string) (int64, bool) {
	start, count := w.Position, int64(len(ids))

	if w.Anchor != nil {
		at := slices.Index(ids, *w.Anchor)
		if at < 0 {
			return 0, false
		}

		// An offset beyond the result means its end; so nothing can overflow.
		start = max(0, int64(at)+min(max(w.Offset, -count), count))
	} else if start < 0 {
		start = max(0, start+count)
	}

	return min(start, count), true
}
