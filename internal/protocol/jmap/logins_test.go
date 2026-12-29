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

//nolint:goconst,wsl_v5 // Scripted products and logins stay readable next to their expectations.
package jmap

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus-director/internal/config"
	"github.com/croessner/nauthilus-director/internal/nauthilus"
	runtimectl "github.com/croessner/nauthilus-director/internal/runtime"
)

const calendarSession = `{"capabilities":{"urn:ietf:params:jmap:core":{"maxCallsInRequest":16},"urn:ietf:params:jmap:calendars":{}},
	"accounts":{"A":{"accountCapabilities":{"urn:ietf:params:jmap:calendars":{"own":true}}},
		"D":{"name":"team","accountCapabilities":{"urn:ietf:params:jmap:calendars":{}}}},
	"primaryAccounts":{"urn:ietf:params:jmap:calendars":"A"},"apiUrl":"https://mail.example.test/jmap/api/","state":"c1"}`

// found is a successful lookup of the fixture account.
func found(subject string) nauthilus.AuthResult {
	return nauthilus.AuthResult{
		Decision: nauthilus.DecisionAuthenticated, Account: testAccount, Subject: subject,
		Attributes: map[string][]string{testShardAttribute: {testShardA}},
	}
}

// calendarHarness has a mail store, and a calendar service with a login of its own.
func calendarHarness(t *testing.T, settings func(*config.JMAPListenerConfig)) (h *harness, mail *product, calendar *product) {
	t.Helper()

	mail = &product{session: primarySession, answer: echoing("p1", "{}"), events: make(chan string, 4)}
	calendar = &product{session: calendarSession, answer: echoing("c1", "{}"), events: make(chan string, 4)}
	h = startHarness(t, harnessOptions{primary: mail, calendar: calendar, settings: settings})
	h.introspector.subject = "u1"

	return h, mail, calendar
}

// requests counts what a product received.
func (p *product) requests() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.headers)
}

// loginRequest builds a request with the password or the token.
func loginRequest(t *testing.T, method string, url string, body io.Reader, basic bool) *http.Request {
	t.Helper()

	request := newRequest(t, method, url, body, basic)
	if !basic {
		request.Header.Set("Authorization", "Bearer "+testToken)
	}

	return request
}

// readSessionFor reads the session with one kind of credential.
func readSessionFor(t *testing.T, h *harness, basic bool) (int, map[string]any) {
	t.Helper()

	client, _ := h.client()
	status, _, body := do(t, client, loginRequest(t, http.MethodGet, h.url("/.well-known/jmap"), nil, basic))

	var session map[string]any
	_ = json.Unmarshal([]byte(body), &session)

	return status, session
}

// capabilityNames lists the capabilities of a session.
func capabilityNames(session map[string]any) string {
	capabilities, _ := session["capabilities"].(map[string]any)
	names := make([]string, 0, len(capabilities))

	for name := range capabilities {
		names = append(names, strings.TrimPrefix(name, "urn:ietf:params:jmap:"))
	}

	slices.Sort(names)

	return strings.Join(names, " ")
}

// TestLoginsOpenProducts gives every login the products that it is good for.
func TestLoginsOpenProducts(t *testing.T) {
	absent := nauthilus.AuthResult{Decision: nauthilus.DecisionRejected}

	for name, test := range map[string]struct {
		accepted []string // of a password; nil for a token
		scopes   []string
		lookups  map[string]nauthilus.AuthResult
		status   int
		want     string
	}{
		"password for all":           {accepted: []string{"jmap", "groupware"}, status: 200, want: "calendars core mail submission"},
		"password for mail":          {accepted: []string{"jmap"}, status: 200, want: "core mail submission"},
		"password for calendars":     {accepted: []string{"groupware"}, status: 200, want: "calendars core"},
		"older authority":            {accepted: []string{}, status: 200, want: "calendars core mail submission"},
		"token for all":              {scopes: []string{"mail", "calendars"}, status: 200, want: "calendars core mail submission"},
		"token for mail":             {scopes: []string{"mail"}, status: 200, want: "core mail submission"},
		"token for calendars":        {scopes: []string{"calendars"}, status: 200, want: "calendars core"},
		"token for something else":   {scopes: []string{"openid"}, status: 403},
		"person without a mailbox":   {scopes: []string{"mail", "calendars"}, lookups: map[string]nauthilus.AuthResult{"jmap": absent}, status: 200, want: "calendars core"},
		"person without anything":    {scopes: []string{"mail", "calendars"}, lookups: map[string]nauthilus.AuthResult{"jmap": absent, "groupware": absent}, status: 401},
		"mailbox not found just now": {scopes: []string{"mail", "calendars"}, lookups: map[string]nauthilus.AuthResult{"jmap": {Decision: nauthilus.DecisionTemporaryFailure}}, status: 503},
		"other person's calendars":   {scopes: []string{"mail", "calendars"}, lookups: map[string]nauthilus.AuthResult{"groupware": found("u2")}, status: 200, want: "core mail submission"},
		"calendars without an ID":    {scopes: []string{"calendars"}, lookups: map[string]nauthilus.AuthResult{"groupware": found("")}, status: 401},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := calendarHarness(t, nil)
			h.authority.accepted, h.introspector.scopes = test.accepted, test.scopes
			h.authority.lookups = map[string]nauthilus.AuthResult{"groupware": found("u1")}

			maps.Copy(h.authority.lookups, test.lookups)

			status, session := readSessionFor(t, h, test.accepted != nil)
			if got := capabilityNames(session); status != test.status || got != test.want {
				t.Fatalf("session = %d %q, want %d %q", status, got, test.status, test.want)
			}

			if test.accepted != nil && !slices.Equal(h.authority.further, []string{"groupware"}) {
				t.Fatalf("further protocols = %v", h.authority.further)
			}

			h.assertEventsRedacted()
		})
	}
}

// TestSubjectOfMailLogin compares the subject for the mail store only if the listener asks for it.
func TestSubjectOfMailLogin(t *testing.T) {
	for require, want := range map[bool]int{false: http.StatusOK, true: http.StatusUnauthorized} {
		h, _, _ := calendarHarness(t, func(settings *config.JMAPListenerConfig) { settings.Auth.Bearer.RequireSubject = require })
		h.authority.lookups = map[string]nauthilus.AuthResult{"jmap": found("u2")}

		if status, _ := readSessionFor(t, h, false); status != want {
			t.Fatalf("required %v: status = %d, want %d", require, status, want)
		}
	}
}

// TestSessionShowsSharedAccounts adds an account that only the calendar service knows, without mail.
func TestSessionShowsSharedAccounts(t *testing.T) {
	h, _, _ := calendarHarness(t, nil)
	_, session := readSessionFor(t, h, true)
	accounts, _ := session["accounts"].(map[string]any)

	sameJSON(t, "shared account", accounts["D"], `{"name":"team","accountCapabilities":{"urn:ietf:params:jmap:calendars":{}}}`)
}

// TestLoginWithoutMail sends nothing of a login for calendars to the mail store.
func TestLoginWithoutMail(t *testing.T) {
	h, mail, calendar := calendarHarness(t, nil)
	h.authority.accepted = []string{"groupware"}
	client, _ := h.client()

	status, answer := callAPI(t, h, `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["Calendar/get",{},"0"]]}`)
	if status != http.StatusOK || answer["sessionState"] != "c1" {
		t.Fatalf("answer = %d %v", status, answer)
	}

	for _, path := range []string{"/jmap/upload/A/", "/jmap/download/A/x/y"} {
		method := http.MethodPost
		if strings.Contains(path, "download") {
			method = http.MethodGet
		}

		do(t, client, newRequest(t, method, h.url(path), nil, true))
	}

	if mail.requests() != 0 || calendar.requests() != 3 || h.placer.openLeases() != 0 {
		t.Fatalf("mail store got %d requests, calendars %d", mail.requests(), calendar.requests())
	}
}

// TestLoginWithoutCalendars refuses a request that names the capability of a service the login is not good for.
func TestLoginWithoutCalendars(t *testing.T) {
	h, mail, calendar := calendarHarness(t, nil)
	h.authority.accepted = []string{"jmap"}

	status, answer := callAPI(t, h, `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["Calendar/get",{},"0"]]}`)
	if status != http.StatusBadRequest || answer["type"] != problemUnknown || mail.requests()+calendar.requests() != 0 {
		t.Fatalf("answer = %d %v", status, answer)
	}
}

// TestLeadingServiceTimesOut bounds the whole of an API answer, although the service leads and has begun it.
func TestLeadingServiceTimesOut(t *testing.T) {
	const stalled = 2 * time.Second

	calendar := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, `{"methodResponses":`)
		_ = http.NewResponseController(writer).Flush()

		select {
		case <-request.Context().Done():
		case <-time.After(stalled):
		}
	})
	h := startHarness(t, harnessOptions{primary: &product{}, calendar: calendar, settings: func(settings *config.JMAPListenerConfig) {
		settings.Timeouts.BackendResponseHeader = config.NewDuration(100 * time.Millisecond)
	}})
	h.authority.accepted = []string{"groupware"}
	client, _ := h.client()
	begin := time.Now()

	response, err := client.Do(newRequest(t, http.MethodPost, h.url("/jmap/api"), strings.NewReader(`{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Calendar/get",{},"0"]]}`), true))
	if err == nil {
		_, err = io.ReadAll(response.Body)
		_ = response.Body.Close()
	}

	if err == nil || time.Since(begin) >= stalled {
		t.Fatalf("answer ended after %s with %v", time.Since(begin), err)
	}
}

// TestCapabilitiesOfOneLoginDoNotBindOthers asks the service although an earlier session of it lacked the capability.
func TestCapabilitiesOfOneLoginDoNotBindOthers(t *testing.T) {
	h, _, calendar := calendarHarness(t, nil)
	calendar.session = `{"capabilities":{"urn:ietf:params:jmap:core":{}},"accounts":{},"state":"c0"}`

	readSessionFor(t, h, true)

	status, answer := callAPI(t, h, `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["Calendar/get",{},"0"]]}`)
	if status != http.StatusOK {
		t.Fatalf("answer = %d %v", status, answer)
	}
}

// TestDestinationStaysInTheTree refuses to copy or move out of a DAV entrance.
func TestDestinationStaysInTheTree(t *testing.T) {
	for destination, want := range map[string]bool{
		"/caldav/a/": true, "https://mail.example.test/caldav/a%20b/c.ics": true, "/carddav/a/": false, "/caldav/../jmap/api": false,
		"/caldav/%2e%2e/x": false, "/caldav//x": false, "caldav/a": false, "": false, "%zz": false,
	} {
		if got := insideTree([]string{destination}, endpointCalDAV); got != want {
			t.Errorf("%q: %v, want %v", destination, got, want)
		}
	}
}

// TestDownloadsFollowThePrefix sends a file to the product that made its ID.
func TestDownloadsFollowThePrefix(t *testing.T) {
	h, mail, calendar := calendarHarness(t, nil)
	client, _ := h.client()

	for _, path := range []string{"/jmap/download/A/cal-1/x", "/jmap/download/A/%63al-1/x", "/jmap/downlo%61d/A/cal-1/x", "/jmap/download/A/m1/cal-1"} {
		do(t, client, newRequest(t, http.MethodGet, h.url(path), nil, true))
	}

	if mail.requests() != 1 || calendar.requests() != 3 {
		t.Fatalf("mail store got %d downloads, calendars %d", mail.requests(), calendar.requests())
	}
}

// TestRevocablePasswordsAreNotKept asks the authority every time when it says so.
func TestRevocablePasswordsAreNotKept(t *testing.T) {
	for noStore, want := range map[bool]int{false: 1, true: 2} {
		h, _, _ := calendarHarness(t, nil)
		h.authority.noStore = noStore

		readSessionFor(t, h, true)
		readSessionFor(t, h, true)

		if checks, _ := h.authority.calls(); checks != want {
			t.Fatalf("no store %v: %d checks, want %d", noStore, checks, want)
		}
	}
}

// TestLeadingServiceStreamEndsOnDrain ends a stream without a mail store like any other.
func TestLeadingServiceStreamEndsOnDrain(t *testing.T) {
	h, mail, _ := calendarHarness(t, nil)
	h.authority.accepted = []string{"groupware"}

	response, reader := openJoinedStream(t, h, "types=*&closeafter=no&ping=0", "")
	defer func() { _ = response.Body.Close() }()

	closed, err := h.sessions.CloseListener(t.Context(), testListener, runtimectl.LocalSessionControl{Action: "drain", Reason: "test"})
	if err != nil || closed != 1 || mail.requests() != 0 {
		t.Fatalf("closed %d streams, error %v, mail store got %d requests", closed, err, mail.requests())
	}

	assertStreamEnds(t, reader)
}

// TestDAVEntrance forwards CalDAV to its product with a login of its own.
func TestDAVEntrance(t *testing.T) {
	var seen *http.Request

	calendar := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = request

		writer.Header().Set("Set-Cookie", "c=d")
		writer.WriteHeader(http.StatusMultiStatus)
		_, _ = io.WriteString(writer, "<multistatus/>")
	})
	h := startHarness(t, harnessOptions{calendar: calendar})
	h.introspector.subject, h.introspector.scopes = "u1", []string{"calendars"}
	h.authority.lookups = map[string]nauthilus.AuthResult{"caldav": found("u1")}
	client, _ := h.client()

	for _, basic := range []bool{true, false} {
		request := loginRequest(t, "PROPFIND", h.url("/caldav/a%20b/"), strings.NewReader("<propfind/>"), basic)
		request.Header.Set("If-Match", `"1"`)
		request.Header.Set("Cookie", "a=b")

		status, header, body := do(t, client, request)
		if status != http.StatusMultiStatus || body != "<multistatus/>" || header.Get("Set-Cookie") != "" {
			t.Fatalf("basic %v: answer = %d %v %s", basic, status, header, body)
		}

		if seen.Method != "PROPFIND" || seen.URL.EscapedPath() != "/caldav/a%20b/" || seen.Header.Get("If-Match") == "" || seen.Header.Get("Cookie") != "" {
			t.Fatalf("forwarded = %s %s %v", seen.Method, seen.URL, seen.Header)
		}
	}

	if policy := h.introspector.policy.Load(); policy.OrConfigured || !slices.Equal(policy.Resources, []string{testCalDAVResource}) {
		t.Fatalf("policy = %+v", policy)
	}

	for _, request := range h.authority.lastRequests {
		if request.Protocol != "caldav" {
			t.Fatalf("authority was asked for %q", request.Protocol)
		}
	}
}

// TestDAVEntranceBounds keeps everything outside the open trees closed.
func TestDAVEntranceBounds(t *testing.T) {
	h, _, _ := calendarHarness(t, nil)
	client, _ := h.client()

	for path, want := range map[string]int{"/carddav/": 404, "/caldavx": 404, "/caldav/../jmap/api/": 404, "/.well-known/carddav": 404} {
		request := newRequest(t, "PROPFIND", h.url("/"), nil, true)
		request.URL.Path = path

		if status, _, _ := do(t, client, request); status != want {
			t.Fatalf("%s = %d, want %d", path, status, want)
		}
	}

	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	request := newRequest(t, "PROPFIND", h.url("/.well-known/caldav"), nil, true)
	request.Header.Del("Authorization")

	if status, header, _ := do(t, client, request); status != http.StatusMovedPermanently || header.Get("Location") != "/caldav/" {
		t.Fatalf("redirect = %d %q", status, header.Get("Location"))
	}
}

// TestMetadata describes the entrances to programs that look for the login server.
func TestMetadata(t *testing.T) {
	const server = "https://login.example.test"

	h, _, _ := calendarHarness(t, func(settings *config.JMAPListenerConfig) {
		settings.Auth.Bearer.Metadata = config.JMAPBearerMetadataConfig{Enabled: true, AuthorizationServers: []string{server}}
	})
	client, _ := h.client()

	for path, want := range map[string]string{
		"":                  `{"resource":"https://mail.example.test/","authorization_servers":["` + server + `"],"scopes_supported":["mail","calendars"],"bearer_methods_supported":["header"]}`,
		"/.well-known/jmap": `{"resource":"https://mail.example.test/.well-known/jmap","authorization_servers":["` + server + `"],"scopes_supported":["mail","calendars"],"bearer_methods_supported":["header"]}`,
		"/caldav/":          `{"resource":"https://mail.example.test/caldav/","authorization_servers":["` + server + `"],"scopes_supported":["calendars"],"bearer_methods_supported":["header"]}`,
		"/caldav/a/":        "",
		"/jmap/api":         "",
		"/carddav/":         "",
		"/other":            "",
	} {
		request := newRequest(t, http.MethodGet, h.url(pathMetadata+path), nil, true)
		request.Header.Del("Authorization")
		request.Host = "evil.example.test"

		status, _, body := do(t, client, request)
		if want == "" {
			if status != http.StatusNotFound {
				t.Fatalf("%q = %d", path, status)
			}

			continue
		}

		sameJSON(t, path, body, want)
	}

	request := newRequest(t, "PROPFIND", h.url("/caldav/x/"), nil, true)
	request.Header.Del("Authorization")

	_, header, _ := do(t, client, request)

	const challenge = `Bearer realm="jmap", scope="calendars", resource_metadata="https://mail.example.test/.well-known/oauth-protected-resource/caldav/"`
	if got := header.Values("WWW-Authenticate"); len(got) != 2 || got[1] != challenge {
		t.Fatalf("challenges = %q", got)
	}
}
