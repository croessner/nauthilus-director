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
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxPointerTokens = 16
	// maxReferenceWork bounds the documents that the references of one request make the director read.
	maxReferenceWork = 128 << 20
	// maxNames bounds the member names of a request, which cost more memory than their text.
	maxNames = 200_000

	memberUsing      = "using"
	memberCalls      = "methodCalls"
	memberCreatedIDs = "createdIds"

	nameError                   = "error" // the name of the response to a call that failed
	errorInvalidResultReference = "invalidResultReference"
	errorRequestTooLarge        = "requestTooLarge"
	errorServerUnavailable      = "serverUnavailable"
	errorServerFail             = "serverFail"
	errorServerPartialFail      = "serverPartialFail"
	errorForbidden              = "forbidden"
)

var (
	errNotAnObject = errors.New("jmap: not a JSON object of the expected form")
	errNotIJSON    = errors.New("jmap: not I-JSON")
	errTooComplex  = errors.New("jmap: too many member names")
	errReference   = errors.New("jmap: result reference does not resolve")
)

// invocation is one method call or response (RFC 8620 section 3.2).
type invocation struct {
	name string
	args json.RawMessage
	id   string
}

// UnmarshalJSON accepts exactly a name, an object and a call ID.
func (i *invocation) UnmarshalJSON(raw []byte) error {
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		return err
	}

	if len(parts) != 3 || parts[0][0] != '"' || !isObject(parts[1]) || parts[2][0] != '"' {
		return errNotAnObject
	}

	i.args = parts[1]

	return errors.Join(json.Unmarshal(parts[0], &i.name), json.Unmarshal(parts[2], &i.id))
}

// MarshalJSON writes the three members in order.
func (i invocation) MarshalJSON() ([]byte, error) {
	return encodeJSON([]any{i.name, i.args, i.id})
}

// methodError is the response to a call that no product answered.
func methodError(kind string, id string) invocation {
	return invocation{name: nameError, args: json.RawMessage(`{"type":"` + kind + `"}`), id: id}
}

// envelope is a JMAP request object (RFC 8620 section 3.3).
type envelope struct {
	members    map[string]json.RawMessage
	using      []string
	calls      []invocation
	createdIDs map[string]string
}

// parseEnvelope reads a request strictly. The products parse it again, so a request that could be
// read in two ways must not be divided.
func parseEnvelope(body []byte) (*envelope, error) {
	if err := checkIJSON(body); err != nil {
		return nil, err
	}

	members, err := decodeObject(body)
	if err != nil {
		return nil, err
	}

	// Some decoders take a member whose name differs in case only for the known one.
	for name := range members {
		for _, known := range []string{memberUsing, memberCalls, memberCreatedIDs} {
			if name != known && strings.EqualFold(name, known) {
				return nil, errNotAnObject
			}
		}
	}

	e := &envelope{members: members}
	if err := errors.Join(json.Unmarshal(members[memberUsing], &e.using), json.Unmarshal(members[memberCalls], &e.calls)); err != nil {
		return nil, err
	}

	if e.using == nil || e.calls == nil {
		return nil, errNotAnObject
	}

	if raw, ok := members[memberCreatedIDs]; ok {
		if err := json.Unmarshal(raw, &e.createdIDs); err != nil {
			return nil, err
		}
	}

	return e, nil
}

// request renders the request to one product; it always asks for the creation IDs.
func (e *envelope) request(using []string, calls []invocation, created map[string]string) ([]byte, error) {
	return encodeJSON(map[string]any{memberUsing: using, memberCalls: calls, memberCreatedIDs: created})
}

// withUsing renders the client's request with other capabilities and nothing else changed.
func (e *envelope) withUsing(using []string) ([]byte, error) {
	raw, err := encodeJSON(using)
	if err != nil {
		return nil, err
	}

	members := maps.Clone(e.members)
	members[memberUsing] = raw

	return encodeJSON(members)
}

// answer is a JMAP response object (RFC 8620 section 3.4).
type answer struct {
	Responses    []invocation      `json:"methodResponses"`
	CreatedIDs   map[string]string `json:"createdIds,omitempty"`
	SessionState string            `json:"sessionState"`
}

// decodeObject reads one JSON object with exact member names. The caller has checked the document, so
// that every name is unique and nothing follows.
func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	if !isObject(raw) {
		return nil, errNotAnObject
	}

	var members map[string]json.RawMessage

	return members, json.Unmarshal(raw, &members)
}

// checkIJSON accepts one JSON value whose objects, nested ones included, have unique member names
// (RFC 7493), and nothing after it. Products differ in how they read anything else.
func checkIJSON(body []byte) error {
	if !utf8.Valid(body) {
		return errNotIJSON
	}

	var open []map[string]bool // the names of every open object, nil for a list

	names := 0

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	for isName := false; ; {
		token, err := decoder.Token()
		if err != nil {
			return errNotIJSON
		}

		switch token {
		case json.Delim('{'):
			open = append(open, map[string]bool{})
			isName = true

			continue
		case json.Delim('['):
			open = append(open, nil)
			isName = false

			continue
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		default:
			if name, _ := token.(string); isName {
				if open[len(open)-1][name] {
					return errNotIJSON
				}

				if names++; names > maxNames {
					return errTooComplex
				}

				open[len(open)-1][name] = true
				isName = false

				continue
			}
		}

		if len(open) == 0 {
			// The one value is complete; only white space may follow.
			if _, err := decoder.Token(); errors.Is(err, io.EOF) {
				return nil
			}

			return errNotIJSON
		}

		isName = open[len(open)-1] != nil
	}
}

// encodeJSON marshals without HTML escapes and without a trailing line break.
func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer

	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(value); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// isObject reports whether a valid JSON value is an object.
func isObject(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '{'
}

// resultReference is the value of an argument whose name starts with "#" (RFC 8620 section 3.7).
type resultReference struct {
	ResultOf string `json:"resultOf"`
	Name     string `json:"name"`
	Path     string `json:"path"`
}

// resolver replaces result references within the bounds of one request.
type resolver struct {
	size int64 // what the resolved values may still occupy
	work int64 // how much of earlier responses may still be read
}

// resolve replaces the references of one call that point to earlier responses. One that points to
// nothing yet stays: the call it names may precede it in the same request to the product.
func (r *resolver) resolve(args json.RawMessage, earlier []invocation) (json.RawMessage, error) {
	if !bytes.Contains(args, []byte(`"#`)) && !bytes.Contains(args, []byte(`"\u0023`)) {
		return args, nil
	}

	members, err := decodeObject(args)
	if err != nil {
		return args, nil //nolint:nilerr // the product refuses the arguments
	}

	changed := false

	for _, name := range slices.Sorted(maps.Keys(members)) {
		plain, isReference := strings.CutPrefix(name, "#")
		if _, both := members[plain]; !isReference || both {
			continue
		}

		var reference resultReference
		if json.Unmarshal(members[name], &reference) != nil {
			continue
		}

		index := slices.IndexFunc(earlier, func(response invocation) bool { return response.id == reference.ResultOf })
		if index < 0 {
			continue
		}

		value, err := r.value(earlier[index], reference)
		if err != nil {
			return nil, err
		}

		delete(members, name)

		members[plain], changed = value, true
	}

	if !changed {
		return args, nil
	}

	return encodeJSON(members)
}

// value reads what a reference selects from one response.
func (r *resolver) value(response invocation, reference resultReference) (json.RawMessage, error) {
	if response.name != reference.Name {
		return nil, errReference
	}

	if r.work -= int64(len(response.args)); r.work < 0 {
		return nil, errCaptureLimit
	}

	value, err := evaluatePointer(response.args, reference.Path)
	if err != nil {
		return nil, err
	}

	if r.size -= int64(len(value)); r.size < 0 {
		return nil, errCaptureLimit
	}

	return value, nil
}

// evaluatePointer applies a JSON pointer in which "*" stands for every element of a list.
func evaluatePointer(document json.RawMessage, path string) (json.RawMessage, error) {
	if path == "" {
		return document, nil
	}

	if path[0] != '/' || strings.Count(path, "/") > maxPointerTokens {
		return nil, errReference
	}

	return evaluateTokens(document, strings.Split(path[1:], "/"))
}

// evaluateTokens descends one token per level.
func evaluateTokens(value json.RawMessage, tokens []string) (json.RawMessage, error) {
	if len(tokens) == 0 {
		return value, nil
	}

	if isObject(value) {
		var members map[string]json.RawMessage
		if json.Unmarshal(value, &members) != nil {
			return nil, errReference
		}

		member, ok := members[strings.NewReplacer("~1", "/", "~0", "~").Replace(tokens[0])]
		if !ok {
			return nil, errReference
		}

		return evaluateTokens(member, tokens[1:])
	}

	var elements []json.RawMessage
	if json.Unmarshal(value, &elements) != nil || elements == nil {
		return nil, errReference
	}

	if tokens[0] == "*" {
		return evaluateAll(elements, tokens[1:])
	}

	index, err := strconv.Atoi(tokens[0])
	if err != nil || index < 0 || index >= len(elements) || strconv.Itoa(index) != tokens[0] {
		return nil, errReference
	}

	return evaluateTokens(elements[index], tokens[1:])
}

// evaluateAll collects the values of every element; lists among them are joined.
func evaluateAll(elements []json.RawMessage, tokens []string) (json.RawMessage, error) {
	collected := make([]json.RawMessage, 0, len(elements))

	for _, element := range elements {
		value, err := evaluateTokens(element, tokens)
		if err != nil {
			return nil, err
		}

		if len(value) > 0 && value[0] == '[' {
			var inner []json.RawMessage
			if json.Unmarshal(value, &inner) != nil {
				return nil, errReference
			}

			collected = append(collected, inner...)
		} else {
			collected = append(collected, value)
		}
	}

	return encodeJSON(collected)
}
