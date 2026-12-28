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
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/nauthilus-director/internal/config"
)

const (
	capabilitySubmission = "urn:ietf:params:jmap:submission"
	capabilityMail       = "urn:ietf:params:jmap:mail"
	usingAll             = `"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:submission"]`

	primarySession = `{"capabilities":{"urn:ietf:params:jmap:core":{"maxCallsInRequest":100,"maxObjectsInSet":500,"maxSizeUpload":7},
		"urn:ietf:params:jmap:mail":{},"urn:ietf:params:jmap:submission":{"old":true}},
		"accounts":{"A":{"name":"alice","accountCapabilities":{"urn:ietf:params:jmap:mail":{},"urn:ietf:params:jmap:submission":{"old":true}}},
			"B":{"name":"shared","accountCapabilities":{"urn:ietf:params:jmap:mail":{},"urn:ietf:params:jmap:submission":{"old":true}}}},
		"primaryAccounts":{"urn:ietf:params:jmap:mail":"A","urn:ietf:params:jmap:submission":"A"},
		"apiUrl":"https://mail.example.test/jmap/api/","state":"p1"}`
	serviceSession = `{"capabilities":{"urn:ietf:params:jmap:core":{"maxCallsInRequest":16,"maxObjectsInSet":50,"maxSizeUpload":1},
		"urn:ietf:params:jmap:submission":{}},
		"accounts":{"A":{"accountCapabilities":{"urn:ietf:params:jmap:submission":{"maxDelayedSend":9}}},"C":{"accountCapabilities":{}}},
		"primaryAccounts":{"urn:ietf:params:jmap:submission":"A"},"apiUrl":"https://wrong.example.test/","state":"s1"}`
)

// product is a scripted JMAP server.
type product struct {
	session string
	// answer returns the status and body for the API request it is given.
	answer func(body string) (int, string)
	// during runs inside every request.
	during func()
	events chan string // what an event stream sends; "" ends it
	stall  bool        // the session answer never ends
	refuse bool        // event streams get 401

	mu      sync.Mutex
	bodies  []string
	headers []http.Header
	queries []string
}

// ServeHTTP answers one endpoint.
func (p *product) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)

	p.mu.Lock()
	p.headers = append(p.headers, request.Header.Clone())
	p.queries = append(p.queries, request.URL.RawQuery)
	if request.URL.Path == "/jmap/api/" {
		p.bodies = append(p.bodies, string(body))
	}
	p.mu.Unlock()

	if p.during != nil {
		p.during()
	}

	switch request.URL.Path {
	case "/.well-known/jmap":
		if p.session == "" {
			writer.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		_, _ = io.WriteString(writer, p.session)

		if p.stall {
			_ = http.NewResponseController(writer).Flush()
			<-request.Context().Done()
		}
	case "/jmap/api/":
		status, answer := p.answer(string(body))
		if status == 0 {
			panic(http.ErrAbortHandler)
		}

		writer.WriteHeader(status)

		if start, cut := strings.CutSuffix(answer, "CUT"); cut {
			_, _ = io.WriteString(writer, start)
			_ = http.NewResponseController(writer).Flush()

			panic(http.ErrAbortHandler)
		}

		_, _ = io.WriteString(writer, answer)
	case "/jmap/eventsource/":
		if p.refuse {
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		p.stream(writer, request)
	}
}

// stream sends what the test hands over.
func (p *product) stream(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(writer, ": open\n\n")
	_ = http.NewResponseController(writer).Flush()

	for {
		select {
		case <-request.Context().Done():
			return
		case text := <-p.events:
			if text == "" {
				return
			}

			_, _ = io.WriteString(writer, text)
			_ = http.NewResponseController(writer).Flush()
		}
	}
}

// received returns the API request bodies so far.
func (p *product) received() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.bodies)
}

// echoing answers every call with its own name and arguments.
func echoing(state string, created string) func(string) (int, string) {
	return func(body string) (int, string) {
		var request struct {
			MethodCalls json.RawMessage `json:"methodCalls"`
		}

		_ = json.Unmarshal([]byte(body), &request)

		return http.StatusOK, `{"methodResponses":` + string(request.MethodCalls) + `,"createdIds":` + created + `,"sessionState":"` + state + `"}`
	}
}

// callAPI posts one JMAP request and decodes the answer.
func callAPI(t *testing.T, h *harness, body string) (int, map[string]any) {
	t.Helper()

	client, _ := h.client()
	request := newRequest(t, http.MethodPost, h.url("/jmap/api/"), strings.NewReader(body), true)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cookie", "a=b")
	request.Header.Set("Idempotency-Key", "k")

	status, _, answer := do(t, client, request)

	var decoded map[string]any
	if err := json.Unmarshal([]byte(answer), &decoded); err != nil {
		t.Fatalf("answer %d is no object: %s", status, answer)
	}

	return status, decoded
}

// sameJSON compares a value with a document.
func sameJSON(t *testing.T, what string, got any, want string) {
	t.Helper()

	if text, ok := got.(string); ok {
		_ = json.Unmarshal([]byte(text), &got)
	}

	var expected any
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatalf("bad expectation: %v", err)
	}

	if !reflect.DeepEqual(got, expected) {
		rendered, _ := json.Marshal(got)
		t.Fatalf("%s = %s\nwant %s", what, rendered, want)
	}
}

// TestServicesJoinSession verifies ownership of capabilities, accounts and limits.
func TestServicesJoinSession(t *testing.T) {
	for name, test := range map[string]struct{ service, capabilities, account, primary, state string }{
		"both": {
			service:      serviceSession,
			capabilities: `{"urn:ietf:params:jmap:core":{"maxCallsInRequest":16,"maxObjectsInSet":50,"maxSizeUpload":7},"urn:ietf:params:jmap:mail":{},"urn:ietf:params:jmap:submission":{}}`,
			account:      `{"urn:ietf:params:jmap:mail":{},"urn:ietf:params:jmap:submission":{"maxDelayedSend":9}}`,
			primary:      `{"urn:ietf:params:jmap:mail":"A","urn:ietf:params:jmap:submission":"A"}`,
			state:        "p1",
		},
		"service away": {
			capabilities: `{"urn:ietf:params:jmap:core":{"maxCallsInRequest":64,"maxObjectsInSet":500,"maxSizeUpload":7},"urn:ietf:params:jmap:mail":{}}`,
			account:      `{"urn:ietf:params:jmap:mail":{}}`,
			primary:      `{"urn:ietf:params:jmap:mail":"A"}`,
			state:        "p1!submission",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := startHarness(t, harnessOptions{primary: &product{session: primarySession}, service: &product{session: test.service}})
			client, _ := h.client()

			status, _, body := do(t, client, newRequest(t, http.MethodGet, h.url("/.well-known/jmap"), nil, true))
			if status != http.StatusOK {
				t.Fatalf("status = %d: %s", status, body)
			}

			var session map[string]any
			if err := json.Unmarshal([]byte(body), &session); err != nil {
				t.Fatal(err)
			}

			accounts, _ := session["accounts"].(map[string]any)
			own, _ := accounts["A"].(map[string]any)
			shared, _ := accounts["B"].(map[string]any)

			if len(accounts) != 2 || session["state"] != test.state || session["apiUrl"] != "https://mail.example.test/jmap/api/" {
				t.Fatalf("session = %s", body)
			}

			sameJSON(t, "capabilities", session["capabilities"], test.capabilities)
			sameJSON(t, "account", own["accountCapabilities"], test.account)
			sameJSON(t, "shared account", shared["accountCapabilities"], `{"urn:ietf:params:jmap:mail":{}}`)
			sameJSON(t, "primaryAccounts", session["primaryAccounts"], test.primary)

			status, header, head := do(t, client, newRequest(t, http.MethodHead, h.url("/.well-known/jmap"), nil, true))
			if status != http.StatusOK || len(head) != 0 || header.Get("Content-Length") == "0" {
				t.Fatalf("HEAD = %d with %d bytes", status, len(head))
			}

			h.assertEventsRedacted()
		})
	}
}

// TestServicesPrimaryRefusesSession passes the refusal of the primary on.
func TestServicesPrimaryRefusesSession(t *testing.T) {
	h := startHarness(t, harnessOptions{primary: &product{}, service: &product{session: serviceSession}})
	client, _ := h.client()

	if status, _, _ := do(t, client, newRequest(t, http.MethodGet, h.url("/.well-known/jmap"), nil, true)); status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want the primary's 503", status)
	}
}

// TestServicesLeavePrimaryRequestsAlone verifies that only an owned capability is removed.
func TestServicesLeavePrimaryRequestsAlone(t *testing.T) {
	primary := &product{answer: echoing("p1", "{}")}
	service := &product{answer: echoing("s1", "{}")}
	h := startHarness(t, harnessOptions{primary: primary, service: service})

	plain := `{ "using":["urn:ietf:params:jmap:core"], "methodCalls":[["Email/get", {"a":1} ,"0"]], "x":1 }`
	callAPI(t, h, plain)
	callAPI(t, h, `{`+usingAll+`,"methodCalls":[["Email/get",{},"0"]]}`)

	got := primary.received()
	if len(got) != 2 || got[0] != plain || len(service.received()) != 0 {
		t.Fatalf("primary received %q, service %q", got, service.received())
	}

	sameJSON(t, "second request", got[1], `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/get",{},"0"]]}`)
}

// TestServicesRefuseDoubtfulRequests verifies that nothing two products could read differently passes.
func TestServicesRefuseDoubtfulRequests(t *testing.T) {
	primary, service := &product{answer: echoing("p1", "{}")}, &product{answer: echoing("s1", "{}")}
	h := startHarness(t, harnessOptions{primary: primary, service: service})

	for name, test := range map[string]struct{ body, kind string }{
		"no JSON":        {`{"using":[`, problemNotJSON},
		"other case":     {`{` + usingAll + `,"methodcalls":[["EmailSubmission/set",{},"0"]],"methodCalls":[]}`, problemNotRequest},
		"twice":          {`{` + usingAll + `,"methodCalls":[],"methodCalls":[["EmailSubmission/set",{},"0"]]}`, problemNotJSON},
		"twice inside":   {`{` + usingAll + `,"methodCalls":[["Email/set",{},"0"],["EmailSubmission/set",{"a":1,"a":2},"1"]]}`, problemNotJSON},
		"trailing":       {`{` + usingAll + `,"methodCalls":[["EmailSubmission/set",{},"0"]]}}`, problemNotJSON},
		"no calls":       {`{` + usingAll + `}`, problemNotRequest},
		"bad invocation": {`{` + usingAll + `,"methodCalls":[["EmailSubmission/set",{},"0"],["Email/get",{}]]}`, problemNotRequest},
		"null name":      {`{` + usingAll + `,"methodCalls":[[null,{},"0"]]}`, problemNotRequest},
		"many calls":     {`{` + usingAll + `,"methodCalls":[["Identity/get",{},"0"]` + strings.Repeat(`,["Identity/get",{},"0"]`, maxDividedCalls) + `]}`, problemLimit},
	} {
		if status, answer := callAPI(t, h, test.body); status != http.StatusBadRequest || answer["type"] != test.kind {
			t.Errorf("%s: %d %v, want %s", name, status, answer, test.kind)
		}
	}

	if len(primary.received())+len(service.received()) != 0 {
		t.Fatal("a refused request reached a product")
	}
}

// TestServicesDivideRequest verifies runs, references and creation IDs in both directions.
func TestServicesDivideRequest(t *testing.T) {
	primary := &product{answer: echoing("p2", `{"draft":"M1"}`)}
	service := &product{answer: echoing("s2", `{"sub":"S1"}`)}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	service.during = func() {
		if h.placer.openLeases() != 0 {
			t.Error("a placement is held while a service is asked")
		}
	}

	status, answer := callAPI(t, h, `{`+usingAll+`,"createdIds":{"x":"X"},"methodCalls":[
		["Email/set",{"list":[{"id":"a"},{"id":"b"}]},"0"],
		["Email/get",{"#ids":{"resultOf":"0","name":"Email/set","path":"/list/*/id"}},"1"],
		["EmailSubmission/set",{"#ids":{"resultOf":"0","name":"Email/set","path":"/list/*/id"}},"2"],
		["Identity/get",{"#ids":{"resultOf":"0","name":"Email/get","path":"/list"}},"3"],
		["Email/get",{"#ids":{"resultOf":"2","name":"EmailSubmission/set","path":"/ids/1"}},"4"]]}`)

	if status != http.StatusOK || answer["sessionState"] != "p2" {
		t.Fatalf("%d %v", status, answer)
	}

	sameJSON(t, "responses", answer["methodResponses"], `[
		["Email/set",{"list":[{"id":"a"},{"id":"b"}]},"0"],
		["Email/get",{"#ids":{"resultOf":"0","name":"Email/set","path":"/list/*/id"}},"1"],
		["EmailSubmission/set",{"ids":["a","b"]},"2"],
		["error",{"type":"invalidResultReference"},"3"],
		["Email/get",{"ids":"b"},"4"]]`)
	sameJSON(t, "createdIds", answer["createdIds"], `{"x":"X","draft":"M1","sub":"S1"}`)

	if got := service.received(); len(got) != 1 {
		t.Fatalf("service received %q", got)
	} else {
		sameJSON(t, "service request", got[0], `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:submission"],
			"methodCalls":[["EmailSubmission/set",{"ids":["a","b"]},"2"]],"createdIds":{"x":"X","draft":"M1"}}`)
	}

	for _, header := range service.headers {
		if header.Get("Cookie") != "" || header.Get("Idempotency-Key") != "" || header.Get("Authorization") == "" {
			t.Fatalf("service received header %v", header)
		}
	}

	h.assertEventsRedacted()
}

// TestServicesAskPrimaryFirst verifies that nothing runs at a service the primary has not agreed to.
func TestServicesAskPrimaryFirst(t *testing.T) {
	refusal := `{"type":"urn:ietf:params:jmap:error:unknownCapability","status":400}`

	for name, test := range map[string]struct{ status, want int }{"refused": {400, 400}, "failed": {500, 500}, "broken": {0, 502}} {
		service := &product{answer: echoing("s", "{}")}
		h := startHarness(t, harnessOptions{service: service, primary: &product{answer: func(string) (int, string) { return test.status, refusal }}})

		client, _ := h.client()
		request := newRequest(t, http.MethodPost, h.url("/jmap/api/"), strings.NewReader(`{`+usingAll+`,"methodCalls":[["EmailSubmission/set",{},"0"]]}`), true)

		if status, _, _ := do(t, client, request); status != test.want || len(service.received()) != 0 {
			t.Errorf("%s: status = %d, service received %d", name, status, len(service.received()))
		}
	}
}

// TestServicesNameFailures verifies what a client learns about calls whose request failed, and that
// no request is repeated.
func TestServicesNameFailures(t *testing.T) {
	calls := `["Email/get",{},"0"],["EmailSubmission/set",{},"1"],["Identity/get",{},"2"]`

	for name, test := range map[string]struct {
		status    int
		body      string
		wait      time.Duration
		set, read string
	}{
		"unavailable":     {status: 503, set: "serverUnavailable", read: "serverUnavailable"},
		"credentials":     {status: 401, set: "forbidden", read: "forbidden"},
		"bad request":     {status: 400, set: "serverFail", read: "serverFail"},
		"internal":        {status: 500, set: "serverPartialFail", read: "serverUnavailable"},
		"connection lost": {status: 0, set: "serverPartialFail", read: "serverUnavailable"},
		"no answer":       {status: 200, wait: 600 * time.Millisecond, set: "serverPartialFail", read: "serverUnavailable"},
		"no JMAP":         {status: 200, body: `{}`, set: "serverPartialFail", read: "serverUnavailable"},
		"answer cut":      {status: 200, body: `{"methodResponses":[["EmailSubmission/set",CUT`, set: "serverPartialFail", read: "serverUnavailable"},
		"answer too large": {
			status: 200, body: `{"methodResponses":[["EmailSubmission/set",{"x":"` + strings.Repeat("x", maxReadResponses+changeResponse) + `"},"1"]]}`,
			set: "serverPartialFail", read: "serverUnavailable",
		},
		"no response": {status: 200, body: `{"methodResponses":[],"sessionState":"s"}`, set: "serverPartialFail", read: "serverUnavailable"},
		"foreign call": {
			status: 200, body: `{"methodResponses":[["Email/get",{},"0"]],"sessionState":"s"}`, set: "serverPartialFail", read: "serverUnavailable",
		},
	} {
		t.Run(name, func(t *testing.T) {
			service := &product{answer: func(string) (int, string) { return test.status, test.body }}
			service.during = func() { time.Sleep(test.wait) }
			h := startHarness(t, harnessOptions{primary: &product{answer: echoing("p", "{}")}, service: service, settings: func(settings *config.JMAPListenerConfig) {
				settings.Timeouts.BackendResponseHeader = config.NewDuration(300 * time.Millisecond)
			}})

			status, answer := callAPI(t, h, `{`+usingAll+`,"methodCalls":[`+calls+`]}`)
			if status != http.StatusOK || len(service.received()) != 1 {
				t.Fatalf("status = %d, service received %d", status, len(service.received()))
			}

			if _, ok := answer["createdIds"]; ok {
				t.Fatal("createdIds without having been asked for")
			}

			sameJSON(t, "responses", answer["methodResponses"], `[["Email/get",{},"0"],["error",{"type":"`+test.set+`"},"1"],["error",{"type":"`+test.read+`"},"2"]]`)
		})
	}
}

// TestServicesKeepLimits verifies that a request a service would refuse is refused before the primary
// changes anything.
func TestServicesKeepLimits(t *testing.T) {
	limited := `{"capabilities":{"urn:ietf:params:jmap:core":{"maxCallsInRequest":2,"maxSizeRequest":400},"urn:ietf:params:jmap:submission":{}},"accounts":{}}`
	without := `{"capabilities":{"urn:ietf:params:jmap:core":{}},"accounts":{}}`
	change, get := `["Email/set",{},"0"]`, `["Identity/get",{},"1"]`

	for name, test := range map[string]struct{ session, calls, want string }{
		"calls":      {limited, change + "," + get + "," + get, "error:limit"},
		"size":       {limited, change + `,["Identity/get",{"x":"` + strings.Repeat("x", 400) + `"},"1"]`, "error:limit"},
		"capability": {without, change + "," + get, "error:unknownCapability"},
	} {
		primary := &product{answer: echoing("p", "{}")}
		h := startHarness(t, harnessOptions{primary: primary, service: &product{session: test.session, answer: echoing("s", "{}")}})

		status, answer := callAPI(t, h, `{`+usingAll+`,"methodCalls":[`+test.calls+`]}`)
		if kind, _ := answer["type"].(string); status != http.StatusBadRequest || !strings.HasSuffix(kind, test.want) || len(primary.received()) != 0 {
			t.Errorf("%s: status = %d, %v, primary received %d", name, status, answer, len(primary.received()))
		}
	}
}

// TestServicesKeepRuns verifies that a reference that fails neither divides a run nor moves a response.
func TestServicesKeepRuns(t *testing.T) {
	service := &product{answer: echoing("s", "{}")}
	h := startHarness(t, harnessOptions{primary: &product{answer: echoing("p", "{}")}, service: service})
	bad := `{"#ids":{"resultOf":"0","name":"Email/get","path":"/none"}}`

	_, answer := callAPI(t, h, `{`+usingAll+`,"methodCalls":[["Email/get",{},"0"],["Identity/get",{"n":1},"1"],["Identity/get",`+bad+`,"2"],["Identity/get",{"n":2},"3"]]}`)

	sameJSON(t, "responses", answer["methodResponses"],
		`[["Email/get",{},"0"],["Identity/get",{"n":1},"1"],["error",{"type":"invalidResultReference"},"2"],["Identity/get",{"n":2},"3"]]`)

	if len(service.received()) != 1 {
		t.Errorf("service received %d requests", len(service.received()))
	}
}

// TestArrange verifies the order of responses and that no call stays without one.
func TestArrange(t *testing.T) {
	response := func(name string, id string) invocation {
		return invocation{name: name, args: json.RawMessage("{}"), id: id}
	}
	run := []runCall{{invocation: response("A/set", "a")}, {invocation: response("B/get", "b"), failure: errorInvalidResultReference}, {invocation: response("C/get", "c")}, {invocation: response("D/set", "a")}, {invocation: response("E/set", "e")}}

	raw, err := encodeJSON(arrange(run, []invocation{response("A/set", "a"), response("X/set", "a"), response("D/set", "a")}))
	if err != nil {
		t.Fatal(err)
	}

	want := `[["A/set",{},"a"],["X/set",{},"a"],["error",{"type":"invalidResultReference"},"b"],["error",{"type":"serverUnavailable"},"c"],["D/set",{},"a"],["error",{"type":"serverPartialFail"},"e"]]`
	if string(raw) != want {
		t.Errorf("arranged %s", raw)
	}
}

// TestCheckIJSON verifies which documents all products read alike.
func TestCheckIJSON(t *testing.T) {
	for body, want := range map[string]bool{
		`{"a":[{"b":1},{"b":2}],"c":{"a":null}} `: true, `[]`: true, `"x"`: true, `{}`: true,
		`{"a":1}}`: false, `{"a":1}]`: false, `{} {}`: false, `{"a":{"b":1,"b":2}}`: false, `{"a":1,"\u0061":2}`: false,
		`[{"a":[],"a":1}]`: false, `{"a":`: false, ``: false, "\"\xff\"": false, `{"a" 1}`: false,
	} {
		if got := checkIJSON([]byte(body)) == nil; got != want {
			t.Errorf("%q: accepted %v", body, got)
		}
	}
}

// TestCheckIJSONNames verifies the bound of the member names.
func TestCheckIJSONNames(t *testing.T) {
	body := `[` + strings.Repeat(`{"a":1},`, maxNames) + `{}]`
	if err := checkIJSON([]byte(body)); err != nil {
		t.Errorf("allowed number: %v", err)
	}

	if err := checkIJSON([]byte(strings.Replace(body, "{}", `{"a":1}`, 1))); !errors.Is(err, errTooComplex) {
		t.Errorf("one more: %v", err)
	}
}

// TestResolveReferences verifies escaped names and the bounds of the work.
func TestResolveReferences(t *testing.T) {
	earlier := []invocation{{name: "Email/get", args: json.RawMessage(`{"ids":["x"]}`), id: "0"}}
	args := json.RawMessage(`{"\u0023ids":{"resultOf":"0","name":"Email/get","path":"/ids"}}`)

	got, err := (&resolver{size: 100, work: 100}).resolve(args, earlier)
	if err != nil || string(got) != `{"ids":["x"]}` {
		t.Errorf("resolved %s, %v", got, err)
	}

	for _, r := range []resolver{{size: 1, work: 100}, {size: 100, work: 1}} {
		if _, err := r.resolve(args, earlier); !errors.Is(err, errCaptureLimit) {
			t.Errorf("bounds %+v: %v", r, err)
		}
	}
}

// TestServicesSessionStalls verifies that a primary that never ends its session answer is given up.
func TestServicesSessionStalls(t *testing.T) {
	primary := &product{session: "{"}
	h := startHarness(t, harnessOptions{service: &product{session: serviceSession}, primary: primary, settings: func(settings *config.JMAPListenerConfig) {
		settings.Timeouts.BackendResponseHeader = config.NewDuration(200 * time.Millisecond)
	}})
	primary.stall = true

	client, _ := h.client()
	if status, _, _ := do(t, client, newRequest(t, http.MethodGet, h.url("/.well-known/jmap"), nil, true)); status != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", status)
	}
}

// TestServicesManyRuns verifies that every request within the advertised number of calls is executed.
func TestServicesManyRuns(t *testing.T) {
	primary, service := &product{answer: echoing("p", "{}")}, &product{answer: echoing("s", "{}")}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	pair := `["Email/set",{},"0"],["EmailSubmission/set",{},"1"]`

	status, answer := callAPI(t, h, `{`+usingAll+`,"methodCalls":[`+pair+strings.Repeat(","+pair, maxDividedCalls/2-1)+`]}`)
	if responses, _ := answer["methodResponses"].([]any); status != http.StatusOK || len(responses) != maxDividedCalls {
		t.Fatalf("status = %d, %d responses", status, len(responses))
	}
}

// TestServicesRefusedStream verifies that a service that never took the credentials does not end the
// stream of the primary.
func TestServicesRefusedStream(t *testing.T) {
	primary, service := &product{events: make(chan string)}, &product{refuse: true}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	_, reader := openJoinedStream(t, h, "types=Email,%20EmailSubmission&closeafter=no&ping=0", "")

	asked := func() bool {
		service.mu.Lock()
		defer service.mu.Unlock()

		return len(service.headers) > 0
	}

	for deadline := time.Now().Add(5 * time.Second); !asked(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the service was not asked")
		}
	}

	primary.events <- change("p1", `"Email":"e1"`)

	if data, _ := nextEvent(t, reader); !strings.Contains(data, "e1") {
		t.Fatalf("event = %s", data)
	}
}

// TestContain verifies that a panic beside the request of a client ends only its own work.
func TestContain(t *testing.T) {
	if contain(func() { panic("synthetic") }) || !contain(func() { panic(http.ErrAbortHandler) }) || !contain(func() {}) {
		t.Fatal("wrong end reported")
	}
}

// TestServicesAskForCredentials verifies that a client learns of expired credentials while nothing
// has happened yet.
func TestServicesAskForCredentials(t *testing.T) {
	service := &product{answer: func(string) (int, string) { return http.StatusUnauthorized, `{}` }}
	h := startHarness(t, harnessOptions{primary: &product{answer: echoing("p", "{}")}, service: service})

	if status, _ := callAPI(t, h, `{`+usingAll+`,"methodCalls":[["Identity/get",{},"0"]]}`); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
}

// openJoinedStream opens an event stream and returns its lines.
func openJoinedStream(t *testing.T, h *harness, query string, lastID string) (*http.Response, *bufio.Reader) {
	t.Helper()

	client, _ := h.client()
	request := newRequest(t, http.MethodGet, h.url("/jmap/eventsource/?"+query), nil, true)
	if lastID != "" {
		request.Header.Set("Last-Event-ID", lastID)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = response.Body.Close() })

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}

	return response, bufio.NewReader(response.Body)
}

// nextEvent reads up to the next event with data.
func nextEvent(t *testing.T, reader *bufio.Reader) (data string, id string) {
	t.Helper()

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended: %v", err)
		}

		if value, ok := strings.CutPrefix(line, "id: "); ok {
			id = strings.TrimSpace(value)
		}

		if value, ok := strings.CutPrefix(line, "data: "); ok {
			return strings.TrimSpace(value), id
		}
	}
}

// change renders a state event.
func change(id string, states string) string {
	return "event: state\nid: " + id + "\ndata: {\"@type\":\"StateChange\",\"changed\":{\"A\":{" + states + "}}}\n\n"
}

// TestServicesJoinEvents verifies filtering, the joined event ID and the return of a service stream.
func TestServicesJoinEvents(t *testing.T) {
	primary, service := &product{events: make(chan string)}, &product{events: make(chan string)}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	_, reader := openJoinedStream(t, h, "types=Email,EmailSubmission&closeafter=no&ping=0", "")

	primary.events <- change("p7", `"Email":"e1","EmailSubmission":"old"`)

	data, _ := nextEvent(t, reader)
	sameJSON(t, "mail event", data, `{"@type":"StateChange","changed":{"A":{"Email":"e1"}}}`)

	service.events <- change("s1", `"Identity":"i1"`) // not wanted
	service.events <- change("s2", `"EmailSubmission":"x1","Email":"no"`)

	data, id := nextEvent(t, reader)
	sameJSON(t, "submission event", data, `{"@type":"StateChange","changed":{"A":{"EmailSubmission":"x1"}}}`)

	if ids := decodeEventID(id); ids[""] != "p7" || ids["submission"] != "s2" {
		t.Fatalf("event ID holds %v", ids)
	}

	service.events <- "" // ends; the director opens it again with the last ID
	service.events <- change("s3", `"EmailSubmission":"x2"`)

	if data, _ = nextEvent(t, reader); !strings.Contains(data, "x2") {
		t.Fatalf("event after the return = %s", data)
	}

	service.mu.Lock()
	last := service.headers[len(service.headers)-1].Get("Last-Event-ID")
	service.mu.Unlock()

	if last != "s2" {
		t.Fatalf("service was asked again from %q", last)
	}

	if _, sessions := h.placer.counts(); sessions != 1 {
		t.Fatalf("sessions = %d, want the primary's lease only", sessions)
	}

	primary.events <- "" // its end is the end

	if _, err := io.ReadAll(reader); err != nil {
		t.Fatalf("stream broke: %v", err)
	}

	openJoinedStream(t, h, "types=*&closeafter=no&ping=0", id)
	primary.events <- change("p8", `"Email":"e2"`) // the stream is open
	service.events <- change("s4", `"Identity":"i2"`)

	primary.mu.Lock()
	defer primary.mu.Unlock()

	if got := primary.headers[len(primary.headers)-1].Get("Last-Event-ID"); got != "p7" {
		t.Fatalf("primary was asked from %q", got)
	}
}

// TestServicesEventsAfterGap verifies that a client that comes back without an event ID of a product
// does not miss what that product changed.
func TestServicesEventsAfterGap(t *testing.T) {
	for name, test := range map[string]struct{ id, primary, service string }{
		"fresh":   {"", "", ""},
		"partial": {encodeEventID(map[string]string{"": "p7"}), "p7", unknownEventID},
		"long":    {encodeEventID(map[string]string{"": strings.Repeat("x", maxEventIDBytes)}), unknownEventID, unknownEventID},
	} {
		primary, service := &product{events: make(chan string)}, &product{events: make(chan string)}
		h := startHarness(t, harnessOptions{primary: primary, service: service})
		openJoinedStream(t, h, "types=*&closeafter=no&ping=0", test.id)

		primary.events <- change("p8", `"Email":"e2"`) // the streams are open
		service.events <- change("s4", `"Identity":"i2"`)

		for product, want := range map[*product]string{primary: test.primary, service: test.service} {
			product.mu.Lock()
			got := product.headers[0].Get("Last-Event-ID")
			product.mu.Unlock()

			if got != want {
				t.Errorf("%s: product was asked from %q, want %q", name, got, want)
			}
		}
	}
}

// TestServicesCloseAfterState ends the joined stream after the first state event of any product.
func TestServicesCloseAfterState(t *testing.T) {
	primary, service := &product{events: make(chan string)}, &product{events: make(chan string)}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	_, reader := openJoinedStream(t, h, "types=Email,EmailSubmission&closeafter=state&ping=30", "")

	service.events <- change("s1", `"EmailSubmission":"x1"`)

	rest, err := io.ReadAll(reader)
	if err != nil || strings.Count(string(rest), "event: state") != 1 {
		t.Fatalf("stream = %q, %v", rest, err)
	}

	waitForOpenLeases(t, h.placer, 0)
}

// TestServicesEventsOfPrimaryOnly leaves a stream without owned types alone.
func TestServicesEventsOfPrimaryOnly(t *testing.T) {
	primary, service := &product{events: make(chan string)}, &product{events: make(chan string)}
	h := startHarness(t, harnessOptions{primary: primary, service: service})
	_, reader := openJoinedStream(t, h, "types=Email&closeafter=no&ping=0", "p1")

	primary.events <- change("p2", `"Email":"e1"`)

	if _, id := nextEvent(t, reader); id != "p2" {
		t.Fatalf("event ID = %q, want the primary's own", id)
	}

	service.mu.Lock()
	defer service.mu.Unlock()

	if len(service.headers) != 0 {
		t.Fatal("the service was asked")
	}
}

// TestMemoryBudget bounds one account without shutting out the others.
func TestMemoryBudget(t *testing.T) {
	var budget memoryBudget

	if !budget.acquire("a", maxAccountBudget) || budget.acquire("a", 1) || !budget.acquire("b", 1) {
		t.Fatal("an account must get its share and not more")
	}

	budget.release("a", maxAccountBudget)
	budget.release("b", 1)

	if budget.used != 0 || len(budget.accounts) != 0 {
		t.Fatalf("budget not empty: %d %v", budget.used, budget.accounts)
	}
}

// TestDecodeEventID verifies that nothing a client invents reaches a header.
func TestDecodeEventID(t *testing.T) {
	for value, want := range map[string]map[string]string{
		"":           {},
		"plain":      {"": "plain"},
		"nd1.%%%":    {},
		"nd1.bnVsbA": {},
		encodeEventID(map[string]string{"": "p", "s": "a\r\nb"}): {"": "p"},
	} {
		if got := decodeEventID(value); !reflect.DeepEqual(got, want) {
			t.Errorf("%q = %v, want %v", value, got, want)
		}
	}
}
