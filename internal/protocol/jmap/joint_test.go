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

//nolint:goconst,wsl_v5 // JMAP documents stay inline so that each case can be read alone.
package jmap

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const usingPrincipals = `"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:principals","urn:ietf:params:jmap:calendars"]`

// scripted answers calls by their names; a missing name gives unknownMethod. An answer that begins with "!" is an error.
func scripted(answers map[string]string) func(string) (int, string) {
	return func(body string) (int, string) {
		var request struct {
			MethodCalls [][]json.RawMessage `json:"methodCalls"`
		}
		_ = json.Unmarshal([]byte(body), &request)

		responses := make([]string, 0, len(request.MethodCalls))
		for _, call := range request.MethodCalls {
			var name string
			_ = json.Unmarshal(call[0], &name)

			answer, ok := answers[name]
			if name == "Core/echo" {
				answer = "{}"
			} else if !ok {
				answer = "!unknownMethod"
			}
			if kind, isError := strings.CutPrefix(answer, "!"); isError {
				name, answer = "error", `{"type":"`+kind+`"}`
			}
			responses = append(responses, fmt.Sprintf(`[%q,%s,%s]`, name, answer, call[2]))
		}

		return http.StatusOK, `{"methodResponses":[` + strings.Join(responses, ",") + `],"sessionState":"s"}`
	}
}

// jointHarness has a mail store and a calendar service that share all types that can be shared.
func jointHarness(t *testing.T, mailAnswers map[string]string, calendarAnswers map[string]string) (*harness, *product, *product) {
	t.Helper()

	mail := &product{session: primarySession, answer: scripted(mailAnswers), events: make(chan string, 4)}
	calendar := &product{session: calendarSession, answer: scripted(calendarAnswers), events: make(chan string, 4)}

	return startHarness(t, harnessOptions{primary: mail, calendar: calendar, shared: []string{typePrincipal, typeShareNotification, typePushSubscription}}), mail, calendar
}

// callOne makes one call and returns the name and the arguments of its only response.
func callOne(t *testing.T, h *harness, using string, name string, args string) (string, map[string]any) {
	t.Helper()

	status, answer := callAPI(t, h, `{`+using+`,"methodCalls":[["`+name+`",`+args+`,"c"]]}`)
	responses, _ := answer["methodResponses"].([]any)
	if status != http.StatusOK || len(responses) != 1 {
		t.Fatalf("%s = %d %v", name, status, answer)
	}

	response, _ := responses[0].([]any)
	if len(response) != 3 || response[2] != "c" {
		t.Fatalf("%s = %v", name, response)
	}
	got, _ := response[0].(string)
	values, _ := response[1].(map[string]any)

	return got, values
}

// lastCall returns the arguments of the first call in the last request that a product got.
func lastCall(t *testing.T, p *product) map[string]any {
	t.Helper()

	var request struct {
		MethodCalls [][]any `json:"methodCalls"`
	}
	bodies := p.received()
	if len(bodies) == 0 || json.Unmarshal([]byte(bodies[len(bodies)-1]), &request) != nil || len(request.MethodCalls) == 0 {
		t.Fatalf("no call in %v", bodies)
	}
	args, _ := request.MethodCalls[0][1].(map[string]any)

	return args
}

// TestJointGet joins the principals of both products.
func TestJointGet(t *testing.T) {
	h, mail, calendar := jointHarness(t,
		map[string]string{"Principal/get": `{"accountId":"A","state":"m1","notFound":["group","x"],"list":[
			{"id":"tom","name":"Tom","email":null,"capabilities":{"urn:mail":{}},"accounts":{"A":{"urn:mail":{}}}}]}`},
		map[string]string{"Principal/get": `{"accountId":"A","state":"c1","notFound":["x"],"list":[{"id":"group","name":"Group"},
			{"id":"tom","name":"tom","email":"tom@example.test","capabilities":{"urn:cal":{"a":1}},"accounts":{"A":{"urn:cal":{}},"T":{}}}]}`})

	name, got := callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"A","ids":["tom","group","x"]}`)
	if name != "Principal/get" {
		t.Fatalf("answer = %s %v", name, got)
	}

	sameJSON(t, "list", got["list"], `[{"id":"tom","name":"Tom","email":"tom@example.test","capabilities":{"urn:mail":{},"urn:cal":{"a":1}},
		"accounts":{"A":{"urn:mail":{},"urn:cal":{}},"T":{}}},{"id":"group","name":"Group"}]`)
	sameJSON(t, "not found", got["notFound"], `["x"]`)

	if want := (states{"": "m1", "calendar": "c1"}).String(); got["state"] != want {
		t.Fatalf("state = %v, want %s", got["state"], want)
	}

	if !strings.Contains(calendar.received()[0], capabilityPrincipals) || strings.Contains(mail.received()[0], capabilityCalendars) {
		t.Fatalf("using of the products: %s %s", mail.received()[0], calendar.received()[0])
	}
}

// TestJointGetOfUnknownObjects asks a product that refuses to look for many only for those that no other one has.
func TestJointGetOfUnknownObjects(t *testing.T) {
	h, mail, _ := jointHarness(t, nil, map[string]string{"Principal/get": `{"accountId":"A","state":"c1","notFound":["own","far"],"list":[{"id":"a"},{"id":"tom","name":"Tom Doe"},{"id":"ann","name":"Ann Doe"}]}`})
	mail.answer = func(body string) (int, string) {
		answer := `!requestTooLarge`
		switch {
		case strings.Contains(body, `"ids":null`):
			answer = `{"accountId":"A","state":"m1","notFound":[],"list":[{"id":"own"},{"id":"tom","name":"TOM"},{"id":"ann","name":"ann@example.test","email":"Ann@example.test"},{"id":"unwanted"}]}`
		case strings.Contains(body, `"ids":["far"]`):
			answer = `{"accountId":"A","state":"m1","notFound":["far"],"list":[]}`
		}

		return scripted(map[string]string{"Principal/get": answer})(body)
	}

	_, got := callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"A","ids":["a","own","tom","ann","far"]}`)
	sameJSON(t, "list", got["list"], `[{"id":"own"},{"id":"tom","name":"Tom Doe"},{"id":"ann","name":"Ann Doe","email":"Ann@example.test"},{"id":"a"}]`)
	sameJSON(t, "not found", got["notFound"], `["far"]`)

	mail.answer = scripted(map[string]string{"Principal/get": "!rateLimit"})
	if name, got := callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"A","ids":["x"]}`); name != "error" || got["type"] != errorRateLimit {
		t.Fatalf("answer = %s %v", name, got)
	}
}

// TestJointLeavesMailAlone keeps a request for mail alone as it is.
func TestJointLeavesMailAlone(t *testing.T) {
	h, mail, calendar := jointHarness(t, map[string]string{"Principal/get": `{"state":"m1"}`}, nil)
	body := `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:principals"],"methodCalls":[["Principal/get",{"accountId":"A"},"c"]]}`

	if status, _ := callAPI(t, h, body); status != http.StatusOK || mail.received()[0] != body || calendar.requests() != 0 {
		t.Fatalf("mail store got %v, calendars %d requests", mail.received(), calendar.requests())
	}
}

// TestJointMissingAccount joins what the one product says that has the account.
func TestJointMissingAccount(t *testing.T) {
	const list = `{"accountId":"D","state":"c1","notFound":[],"list":[{"id":"tom"},{"id":"b"}]}`
	h, mail, _ := jointHarness(t, map[string]string{"Principal/get": "!accountNotFound"}, map[string]string{"Principal/get": list,
		"Principal/changes": `{"oldState":"c1","newState":"c2","hasMoreChanges":false,"created":["b"],"updated":[],"destroyed":[]}`})

	name, got := callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"D"}`)
	if name != "Principal/get" {
		t.Fatalf("answer = %s %v", name, got)
	}
	sameJSON(t, "list", got["list"], `[{"id":"tom"},{"id":"b"}]`)

	state, _ := got["state"].(string)
	if name, got = callOne(t, h, usingPrincipals, "Principal/changes", `{"accountId":"D","sinceState":"`+state+`"}`); name != "Principal/changes" {
		t.Fatalf("changes = %s %v", name, got)
	}
	sameJSON(t, "created", got["created"], `["b"]`)

	// All objects are new when the product gets the account.
	mail.answer = scripted(map[string]string{"Principal/get": `{"accountId":"D","state":"m1","notFound":[],"list":[]}`})
	if name, got = callOne(t, h, usingPrincipals, "Principal/changes", `{"accountId":"D","sinceState":"`+state+`"}`); name != "error" || got["type"] != errorCannotCalculate {
		t.Fatalf("changes with a new account = %s %v", name, got)
	}

	h, _, _ = jointHarness(t, map[string]string{"Principal/get": "!accountNotFound"}, map[string]string{"Principal/get": "!accountNotFound"})
	if name, got = callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"Z"}`); name != "error" || got["type"] != errorNoAccount {
		t.Fatalf("answer = %s %v", name, got)
	}
}

// TestJointChanges joins changes and refuses a state that is not its own.
func TestJointChanges(t *testing.T) {
	h, _, calendar := jointHarness(t,
		map[string]string{"ShareNotification/changes": `{"oldState":"m1","newState":"m2","hasMoreChanges":false,"created":["a","b","both"],"updated":["u"],"destroyed":["z","kept"]}`,
			"ShareNotification/get": `{"state":"m2","list":[{"id":"a"},{"id":"b"},{"id":"both"},{"id":"old"}]}`},
		map[string]string{"ShareNotification/changes": `{"oldState":"c1","newState":"c2","hasMoreChanges":false,"created":["n","both","old","short"],"updated":["u"],"destroyed":[]}`,
			"ShareNotification/get": `{"state":"c2","list":[{"id":"n"},{"id":"both"},{"id":"kept"},{"id":"old"}]}`})
	since := (states{"": "m1", "calendar": "c1"}).String()

	_, got := callOne(t, h, usingPrincipals, "ShareNotification/changes", `{"accountId":"A","sinceState":"`+since+`","maxChanges":8}`)
	sameJSON(t, "changes", got, `{"accountId":"A","oldState":"`+since+`","newState":"`+(states{"": "m2", "calendar": "c2"}).String()+`",
		"hasMoreChanges":false,"created":["a","b","both","n"],"updated":["u","kept","old"],"destroyed":["z"]}`)
	sameJSON(t, "last call to the service", lastCall(t, calendar), `{"accountId":"A","ids":["a","b","both","z","kept","n","old","short"],"properties":["id"]}`)

	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/changes", `{"accountId":"A","sinceState":"`+since+`","maxChanges":7}`); name != "error" || got["type"] != errorCannotCalculate {
		t.Fatalf("limited changes = %s %v", name, got)
	}

	for since, want := range map[string]string{"m1": errorCannotCalculate, (states{"": "m1"}).String(): errorCannotCalculate, "nd1.%": errorCannotCalculate} {
		if name, got := callOne(t, h, usingPrincipals, "ShareNotification/changes", `{"accountId":"A","sinceState":"`+since+`"}`); name != "error" || got["type"] != want {
			t.Fatalf("changes since %q = %s %v", since, name, got)
		}
	}

	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/queryChanges", `{"accountId":"A"}`); name != "error" || got["type"] != errorCannotCalculate {
		t.Fatalf("queryChanges = %s %v", name, got)
	}
}

// TestJointQuery puts the joined result in order and cuts the wanted part out of it.
func TestJointQuery(t *testing.T) {
	h, mail, _ := jointHarness(t,
		map[string]string{"ShareNotification/query": `{"queryState":"m","ids":["a","b"]}`,
			"ShareNotification/get": `{"state":"m","list":[{"id":"a","created":"2026-01-01T00:00:00Z"},{"id":"b","created":"2026-01-03T00:00:00Z"}]}`},
		map[string]string{"ShareNotification/query": `{"queryState":"c","ids":["n","a"]}`,
			"ShareNotification/get": `{"state":"c","list":[{"id":"n","created":"2026-01-02T00:00:00Z"},{"id":"a","created":"2026-01-01T00:00:00Z"}]}`})

	seen := map[string]string{}

	for args, want := range map[string]string{
		``: `{"position":0,"ids":["a","b","n"]}`,
		`,"sort":[{"property":"created","isAscending":false}],"calculateTotal":true`: `{"position":0,"ids":["b","n","a"],"total":3}`,
		`,"sort":[{"property":"created"}],"position":1,"limit":1`:                    `{"position":1,"ids":["n"]}`,
		`,"sort":[{"property":"created"}],"position":-1`:                             `{"position":2,"ids":["b"]}`,
		`,"sort":[{"property":"created"}],"anchor":"n","anchorOffset":-1`:            `{"position":0,"ids":["a","n","b"]}`,
		`,"position":9`: `{"position":3,"ids":[]}`,
	} {
		_, got := callOne(t, h, usingPrincipals, "ShareNotification/query", `{"accountId":"A"`+args+`}`)
		state, _ := got["queryState"].(string)
		if got["canCalculateChanges"] != false || state == "" {
			t.Fatalf("query = %v", got)
		}
		order := "ascending"
		switch {
		case !strings.Contains(args, "sort"):
			order = "none"
		case strings.Contains(args, "false"):
			order = "descending"
		}
		if known := seen[order]; known != "" && known != state {
			t.Fatalf("query state with %s is %s and %s", args, known, state)
		}
		seen[order] = state
		for _, name := range []string{"accountId", "canCalculateChanges", "queryState"} {
			delete(got, name)
		}
		sameJSON(t, "query with "+args, got, want)
	}

	if seen["none"] == seen["ascending"] || seen["descending"] == seen["ascending"] {
		t.Fatalf("the state does not follow the order: %v", seen)
	}

	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/query", `{"accountId":"A","sort":[{"property":"created","collation":"i;basic"}]}`); name != "error" || got["type"] != errorUnsupportedSort {
		t.Fatalf("unknown collation = %s %v", name, got)
	}

	if last := lastCall(t, mail); last["limit"] != nil || last["position"] != nil {
		t.Fatalf("the mail store was asked for a part: %v", last)
	}

	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/query", `{"accountId":"A","anchor":"zz"}`); name != "error" || got["type"] != errorAnchorNotFound {
		t.Fatalf("unknown anchor = %s %v", name, got)
	}
}

// TestJointQueryFilters takes a condition that one product does not know as true for none of its objects.
func TestJointQueryFilters(t *testing.T) {
	h, _, _ := jointHarness(t, map[string]string{"Principal/query": "!unsupportedFilter"}, map[string]string{"Principal/query": `{"queryState":"c","ids":["n"]}`})
	_, got := callOne(t, h, usingPrincipals, "Principal/query", `{"accountId":"A","filter":{"calendarAddress":"x"}}`)
	sameJSON(t, "ids", got["ids"], `["n"]`)

	h, _, _ = jointHarness(t, map[string]string{"Principal/query": "!unsupportedFilter"}, map[string]string{"Principal/query": "!unsupportedFilter"})
	if name, got := callOne(t, h, usingPrincipals, "Principal/query", `{"accountId":"A"}`); name != "error" || got["type"] != errorUnsupported {
		t.Fatalf("answer = %s %v", name, got)
	}
}

// TestJointQueryInParts asks a product again that gives less at once than there is.
func TestJointQueryInParts(t *testing.T) {
	h, mail, _ := jointHarness(t, nil, map[string]string{"Principal/query": `{"queryState":"c","ids":["b"]}`})
	parts := map[bool]func(string) (int, string){
		false: scripted(map[string]string{"Principal/query": `{"queryState":"m","position":0,"ids":["a"],"limit":1}`}),
		true:  scripted(map[string]string{"Principal/query": `{"queryState":"m","position":1,"ids":["c"]}`}),
	}
	mail.answer = func(body string) (int, string) { return parts[strings.Contains(body, `"position":1`)](body) }

	_, got := callOne(t, h, usingPrincipals, "Principal/query", `{"accountId":"A","calculateTotal":true}`)
	sameJSON(t, "ids", got["ids"], `["a","c","b"]`)

	parts[true] = scripted(map[string]string{"Principal/query": `{"queryState":"m2","position":1,"ids":["c"]}`})
	if name, got := callOne(t, h, usingPrincipals, "Principal/query", `{"accountId":"A"}`); name != "error" || got["type"] != errorServerUnavailable {
		t.Fatalf("a result that changes = %s %v", name, got)
	}
}

// TestSharersWithoutMailStore leaves everything to the service that leads.
func TestSharersWithoutMailStore(t *testing.T) {
	owner := &service{sharedTypes: []string{typePrincipal}}
	set := &serviceSet{all: []*service{owner}, byCapability: map[string]*service{capabilityCalendars: owner}}

	if got := set.sharersOf("Principal/get", []string{capabilityCalendars}); len(got) != 1 {
		t.Fatalf("sharers = %v", got)
	}

	if set.lead = (&service{}); set.sharersOf("Principal/get", []string{capabilityCalendars}) != nil {
		t.Fatal("a service shares although no mail store leads")
	}
}

// TestJointSet destroys a notification wherever it is.
func TestJointSet(t *testing.T) {
	h, mail, calendar := jointHarness(t,
		map[string]string{"ShareNotification/set": `{"oldState":"m1","newState":"m2","destroyed":["a"],"notDestroyed":{"n":{"type":"notFound"},"x":{"type":"notFound"},"y":{"type":"notFound"}},
			"notCreated":{"k":{"type":"forbidden"}}}`},
		map[string]string{"ShareNotification/set": `{"oldState":"c1","newState":"c1","destroyed":["n"],"notDestroyed":{"a":{"type":"notFound"},"x":{"type":"notFound"},"y":{"type":"forbidden"}}}`})
	joined := (states{"": "m1", "calendar": "c1"}).String()

	_, got := callOne(t, h, usingPrincipals, "ShareNotification/set", `{"accountId":"A","ifInState":"`+joined+`","create":{"k":{}},"destroy":["a","n","x","y"]}`)
	sameJSON(t, "set", got, `{"oldState":"`+joined+`","newState":"`+(states{"": "m2", "calendar": "c1"}).String()+`","destroyed":["a","n"],
		"notDestroyed":{"x":{"type":"notFound"},"y":{"type":"forbidden"}},"notCreated":{"k":{"type":"forbidden"}}}`)
	sameJSON(t, "call to the mail store", lastCall(t, mail), `{"accountId":"A","ifInState":"m1","create":{"k":{}},"destroy":["a","n","x","y"]}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), `{"accountId":"A","ifInState":"c1","destroy":["a","n","x","y"]}`)

	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/set", `{"accountId":"A","ifInState":"m1","destroy":["a"]}`); name != "error" || got["type"] != errorStateMismatch {
		t.Fatalf("other state = %s %v", name, got)
	}

	// The first change has happened when the second product fails.
	calendar.answer = func(string) (int, string) { return http.StatusServiceUnavailable, "{}" }
	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/set", `{"accountId":"A","destroy":["a"]}`); name != "error" || got["type"] != errorServerPartialFail {
		t.Fatalf("second failure = %s %v", name, got)
	}
	mail.answer = scripted(map[string]string{"Principal/set": `{"oldState":null,"newState":"m2","updated":{"p":null}}`})
	if name, got := callOne(t, h, usingPrincipals, "Principal/set", `{"accountId":"A","update":{"p":{"name":"x"}}}`); name != "error" || got["type"] != errorServerPartialFail {
		t.Fatalf("failure after an update = %s %v", name, got)
	}

	// A product that does not know its old state leaves none for all, and nothing destroyed is null.
	calendar.answer = scripted(map[string]string{"Principal/set": `{"oldState":"c1","newState":"c1","destroyed":null,"notDestroyed":{"q":{"type":"notFound"}}}`})
	mail.answer = scripted(map[string]string{"Principal/set": `{"oldState":null,"newState":"m2","destroyed":null,"notDestroyed":{"q":{"type":"notFound"}}}`})
	_, got = callOne(t, h, usingPrincipals, "Principal/set", `{"accountId":"A","destroy":["q"]}`)
	sameJSON(t, "nothing destroyed", got, `{"oldState":null,"newState":"`+(states{"": "m2", "calendar": "c1"}).String()+`","destroyed":null,"notDestroyed":{"q":{"type":"notFound"}}}`)

	if name, got := callOne(t, h, usingPrincipals, "Principal/get", `{"accountId":"A","ids":["a"],"#ids":{"resultOf":"q","name":"X/query","path":"/ids"}}`); name != "error" || got["type"] != errorInvalidArgument {
		t.Fatalf("argument and reference = %s %v", name, got)
	}
	if name, got := callOne(t, h, usingPrincipals, "ShareNotification/set", `{"accountId":"A","#destroy":{"resultOf":"q","name":"X/query","path":"/ids"}}`); name != "error" || got["type"] != errorInvalidResultReference {
		t.Fatalf("open reference = %s %v", name, got)
	}
}

// TestJointInOrder runs a joined call between others and lets a later call refer to it.
func TestJointInOrder(t *testing.T) {
	h, mail, calendar := jointHarness(t,
		map[string]string{"Principal/query": `{"queryState":"m","ids":["tom"]}`, "Principal/get": `{"state":"m","notFound":[],"list":[{"id":"tom"}]}`},
		map[string]string{"Principal/query": `{"queryState":"c","ids":["eva"]}`, "Principal/get": `{"state":"c","notFound":[],"list":[{"id":"eva"}]}`,
			"Principal/getAvailability": `{"list":[]}`})

	status, answer := callAPI(t, h, `{`+usingPrincipals+`,"methodCalls":[["Principal/query",{"accountId":"A"},"0"],
		["Principal/get",{"accountId":"A","#ids":{"resultOf":"0","name":"Principal/query","path":"/ids"}},"1"],["Principal/getAvailability",{"accountId":"A"},"2"]]}`)
	responses, _ := answer["methodResponses"].([]any)
	if status != http.StatusOK || len(responses) != 3 || answer["sessionState"] != "s" {
		t.Fatalf("answer = %d %v", status, answer)
	}

	if !strings.Contains(mail.received()[1], `"ids":["tom","eva"]`) || !strings.Contains(calendar.received()[1], `"ids":["tom","eva"]`) ||
		len(mail.received()) != 2 || !strings.Contains(calendar.received()[2], methodAvailability) {
		t.Fatalf("mail store got %v, calendars %v", mail.received(), calendar.received())
	}
}

// TestSubscriptionsFollowTheMailStore gives a subscription the same ID everywhere.
func TestSubscriptionsFollowTheMailStore(t *testing.T) {
	const using = `"using":["urn:ietf:params:jmap:core"]`
	h, mail, calendar := jointHarness(t,
		map[string]string{typePushSubscription + "/set": `{"created":{"k":{"id":"P1","expires":"2026-01-08T00:00:00Z"}}}`,
			typePushSubscription + "/get": `{"list":[{"id":"P1"}],"notFound":[]}`},
		map[string]string{typePushSubscription + "/set": `{"created":{"k":{"id":"P1","expires":"2026-01-07T00:00:00Z"}}}`})

	_, got := callOne(t, h, using, typePushSubscription+"/set", `{"create":{"k":{"url":"https://push.example.test/1","types":null}}}`)
	sameJSON(t, "created", got["created"], `{"k":{"id":"P1","expires":"2026-01-07T00:00:00Z"}}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), `{"create":{"k":{"id":"P1","url":"https://push.example.test/1","types":null,"expires":"2026-01-08T00:00:00Z"}}}`)

	if !strings.Contains(calendar.received()[0], capabilityJoined) || strings.Contains(mail.received()[0], capabilityJoined) {
		t.Errorf("only the service gets an ID that it did not choose: %s %s", mail.received()[0], calendar.received()[0])
	}

	// The mail store knows them all, so nobody else is asked.
	before := len(calendar.received())
	if _, got = callOne(t, h, using, typePushSubscription+"/get", `{"ids":null}`); len(calendar.received()) != before {
		t.Fatalf("the service was asked: %v", calendar.received())
	}
	sameJSON(t, "list", got["list"], `[{"id":"P1"}]`)

	// A change of what the same call creates reaches the service by the real ID.
	mail.answer = scripted(map[string]string{typePushSubscription + "/set": `{"created":{"k":{"id":"P1"}},"updated":{"P1":null}}`})
	callOne(t, h, using, typePushSubscription+"/set", `{"create":{"k":{}},"update":{"#k":{"types":["Email"]}}}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), `{"create":{"k":{"id":"P1"}},"update":{"P1":{"types":["Email"]}}}`)

	// The lead says nothing about an end that it took as it was.
	mail.answer = scripted(map[string]string{typePushSubscription + "/set": `{"created":{"k":{"id":"P1"}}}`})
	_, got = callOne(t, h, using, typePushSubscription+"/set", `{"create":{"k":{"url":"https://push.example.test/1","expires":"2026-01-08T00:00:00Z"}}}`)
	sameJSON(t, "shorter end", got["created"], `{"k":{"id":"P1","expires":"2026-01-07T00:00:00Z"}}`)

	// Without the service mail goes on.
	calendar.answer = func(string) (int, string) { return http.StatusServiceUnavailable, "{}" }
	if name, got := callOne(t, h, using, typePushSubscription+"/set", `{"create":{"k":{"url":"https://push.example.test/1"}}}`); name == "error" || got["created"] == nil {
		t.Fatalf("answer = %s %v", name, got)
	}
}

// TestSubscriptionsAreConfirmed accepts the code of each product.
func TestSubscriptionsAreConfirmed(t *testing.T) {
	const (
		using   = `"using":["urn:ietf:params:jmap:core"]`
		refusal = `{"updated":null,"notUpdated":{"P1":{"type":"invalidProperties"}}}`
		consent = `{"updated":{"P1":null},"notUpdated":null}`
		confirm = `{"update":{"P1":{"verificationCode":"x"}}}`
	)
	set := typePushSubscription + "/set"

	h, _, calendar := jointHarness(t, map[string]string{set: refusal}, map[string]string{set: consent})
	_, got := callOne(t, h, using, set, confirm)
	sameJSON(t, "code of the service", got, `{"updated":{"P1":null},"notUpdated":null}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), confirm)

	h, _, calendar = jointHarness(t, map[string]string{set: consent}, map[string]string{set: refusal})
	_, got = callOne(t, h, using, set, confirm)
	sameJSON(t, "code of the mail store", got, consent)
	if len(calendar.received()) != 0 {
		t.Fatalf("the service got the code of the mail store")
	}

	h, _, _ = jointHarness(t, map[string]string{set: refusal}, map[string]string{set: refusal})
	_, got = callOne(t, h, using, set, confirm)
	sameJSON(t, "wrong code", got, refusal)

	// Both have to end a subscription or make it last longer.
	h, _, calendar = jointHarness(t, map[string]string{set: `{"updated":{"P1":null},"destroyed":["P2"]}`},
		map[string]string{set: `{"updated":{"P1":{"expires":"2026-01-02T00:00:00Z"}},"destroyed":["P2"]}`})
	_, got = callOne(t, h, using, set, `{"update":{"P1":{"expires":"2026-01-09T00:00:00Z"}},"destroy":["P2"]}`)
	sameJSON(t, "set", got, `{"updated":{"P1":{"expires":"2026-01-02T00:00:00Z"}},"notUpdated":null,"destroyed":["P2"],"notDestroyed":null}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), `{"update":{"P1":{"expires":"2026-01-09T00:00:00Z"}},"destroy":["P2"]}`)
}

// TestSubscriptionsAreConfirmedAndRenewed gives what comes along with a code to both products, whose ever the code is.
func TestSubscriptionsAreConfirmedAndRenewed(t *testing.T) {
	const (
		using = `"using":["urn:ietf:params:jmap:core"]`
		both  = `{"update":{"P1":{"verificationCode":"x","expires":"2026-01-09T00:00:00Z"}}}`
		rest  = `{"update":{"P1":{"expires":"2026-01-09T00:00:00Z"}}}`
	)
	set := typePushSubscription + "/set"
	refuse := scripted(map[string]string{set: `{"updated":null,"notUpdated":{"P1":{"type":"invalidProperties"}}}`})
	consent := scripted(map[string]string{set: `{"updated":{"P1":null},"notUpdated":null}`})
	shorten := scripted(map[string]string{set: `{"updated":{"P1":{"expires":"2026-01-08T00:00:00Z"}},"notUpdated":null}`})

	h, mail, calendar := jointHarness(t, nil, nil)
	calendar.answer = consent
	mail.answer = func(body string) (int, string) {
		if strings.Contains(body, "verificationCode") {
			return refuse(body)
		}

		return shorten(body)
	}

	_, got := callOne(t, h, using, set, both)
	sameJSON(t, "code of the service", got, `{"updated":{"P1":{"expires":"2026-01-08T00:00:00Z"}},"notUpdated":null}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), both)
	sameJSON(t, "last call to the mail store", lastCall(t, mail), rest)

	mail.answer, calendar.answer = consent, shorten
	_, got = callOne(t, h, using, set, both)
	sameJSON(t, "code of the mail store", got, `{"updated":{"P1":{"expires":"2026-01-08T00:00:00Z"}},"notUpdated":null}`)
	sameJSON(t, "call to the service", lastCall(t, calendar), rest)
}

// TestLostSubscriptions ends a subscription that is to last longer but that the service does not have.
func TestLostSubscriptions(t *testing.T) {
	const using = `"using":["urn:ietf:params:jmap:core"]`
	set := typePushSubscription + "/set"
	h, mail, _ := jointHarness(t, nil, map[string]string{set: `{"notUpdated":{"P1":{"type":"notFound"}}}`})
	mail.answer = func(body string) (int, string) {
		answer := `{"updated":{"P1":null},"notUpdated":null}`
		if strings.Contains(body, "destroy") {
			answer = `{"destroyed":["P1"]}`
		}

		return scripted(map[string]string{set: answer})(body)
	}

	_, got := callOne(t, h, using, set, `{"update":{"P1":{"expires":"2026-01-09T00:00:00Z"}}}`)
	sameJSON(t, "renewed", got, `{"updated":null,"notUpdated":{"P1":{"type":"notFound"}}}`)

	_, got = callOne(t, h, using, set, `{"update":{"P1":{"types":["Email"]}}}`)
	sameJSON(t, "other types", got, `{"updated":{"P1":null},"notUpdated":null}`)
}

// TestSubscriptionsNeedOneKey gives no subscription to a service with a push key of its own.
func TestSubscriptionsNeedOneKey(t *testing.T) {
	set := typePushSubscription + "/set"
	h, _, calendar := jointHarness(t, map[string]string{set: `{"created":{"k":{"id":"P1"}}}`}, map[string]string{set: `{}`})
	calendar.session = strings.Replace(calendarSession, `"capabilities":{`, `"capabilities":{"urn:ietf:params:jmap:webpush-vapid":{"applicationServerKey":"other"},`, 1)

	// The keys are compared before anything is created, also if no client has read a session yet.
	for range 2 {
		callOne(t, h, `"using":["urn:ietf:params:jmap:core"]`, set, `{"create":{"k":{}}}`)

		if len(calendar.received()) != 0 {
			t.Fatalf("the service got %v", calendar.received())
		}

		readSessionFor(t, h, true)
	}
}

// TestJointEvents passes news of a shared type from both products.
func TestJointEvents(t *testing.T) {
	h, mail, calendar := jointHarness(t, nil, nil)
	owner := &service{sharedTypes: []string{typePrincipal}}
	set := &serviceSet{all: []*service{owner}, byDataType: map[string]*service{typePrincipal: owner}}
	if !set.ownsWanted(owner, eventWants{all: true}) || set.ownsWanted(owner, eventWants{types: map[string]bool{"Email": true}}) {
		t.Fatal("a service with shared types only does not fit the wanted types")
	}
	if set.ownerOfMethod(methodAvailability) != owner {
		t.Fatal("availability does not go to the owner of the principals")
	}

	_, reader := openJoinedStream(t, h, "types=ShareNotification&closeafter=no&ping=0", "")

	mail.events <- change("m1", `"ShareNotification":"m","Calendar":"no"`)
	data, _ := nextEvent(t, reader)
	sameJSON(t, "event of the mail store", data, `{"@type":"StateChange","changed":{"A":{"ShareNotification":"m"}}}`)

	calendar.events <- change("c1", `"ShareNotification":"c","Email":"no","Calendar":"unwanted"`)
	data, _ = nextEvent(t, reader)
	sameJSON(t, "event of the service", data, `{"@type":"StateChange","changed":{"A":{"ShareNotification":"c"}}}`)
}

// TestAlertEvents verifies that the alerts of calendar events reach the clients that ask for them.
func TestAlertEvents(t *testing.T) {
	const alert = "event: calendarAlert\ndata: {\"@type\":\"CalendarAlert\",\"alertId\":\"1\"}\n\n"

	for types, want := range map[string]bool{"CalendarAlert": true, "*": true, "CalendarEvent": false} {
		h, _, calendar := jointHarness(t, nil, nil)
		_, reader := openJoinedStream(t, h, "types="+types+"&closeafter=state&ping=0", "")

		calendar.events <- alert
		calendar.events <- change("c1", `"CalendarEvent":"c"`)

		data, _ := nextEvent(t, reader)
		if got := strings.Contains(data, "CalendarAlert"); got != want {
			t.Fatalf("types %s: %s", types, data)
		}

		if types == "*" { // the alert does not end the stream, the state does
			if data, _ = nextEvent(t, reader); !strings.Contains(data, "StateChange") {
				t.Fatalf("after the alert: %s", data)
			}
		}
	}

	// The place in the stream that comes with an alert is not lost.
	numbered, _, calendar := jointHarness(t, nil, nil)
	_, reader := openJoinedStream(t, numbered, "types=*&closeafter=no&ping=0", "")
	calendar.events <- strings.Replace(alert, "\n", "\nid: c7\n", 1)

	if _, id := nextEvent(t, reader); id == "" {
		t.Fatal("the alert came without its ID")
	}

	// Without the mail store the calendar service may lead. The types of the client count there too.
	for dataType, want := range map[string]bool{typeCalendarAlert: true, typeCalendarEvent: false} {
		leading := &joinedStream{call: &clientCall{products: &serviceSet{}}, wants: eventWants{types: map[string]bool{dataType: true}}}
		if got := leading.render(nil, event{name: eventCalendarAlert, data: "{}"}); (got != "") != want {
			t.Fatalf("leading service, type %s: %q", dataType, got)
		}
	}

	// Alerts of tasks take the same way.
	for dataType, want := range map[string]bool{typeTaskAlert: true, typeCalendarAlert: false} {
		leading := &joinedStream{call: &clientCall{products: &serviceSet{}}, wants: eventWants{types: map[string]bool{dataType: true}}}
		if got := leading.render(nil, event{name: eventTaskAlert, data: "{}"}); (got != "") != want {
			t.Fatalf("alert of a task, type %s: %q", dataType, got)
		}
	}

	// Another product does not announce alerts.
	h, _, calendar := jointHarness(t, nil, nil)
	_, reader = openJoinedStream(t, h, "types=*&closeafter=no&ping=0", "")
	calendar.events <- "event: other\ndata: {}\n\n"
	calendar.events <- change("c1", `"CalendarEvent":"c"`)

	if data, _ := nextEvent(t, reader); !strings.Contains(data, "StateChange") {
		t.Fatalf("an unknown event of a service passed: %s", data)
	}
}
