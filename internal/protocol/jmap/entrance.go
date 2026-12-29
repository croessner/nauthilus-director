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
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/croessner/nauthilus-director/internal/config"
	"github.com/croessner/nauthilus-director/internal/nauthilus"
)

// entrance is what a login has to be good for at JMAP, CalDAV or CardDAV.
type entrance struct {
	name string
	// areas are the login areas behind the entrance; the login must be good for at least one.
	areas []loginArea
	// resources are the resource indicators of which a token needs one, orConfigured those of the listener's binding.
	resources    []string
	orConfigured bool
	// address is the path that stands for the entrance in the metadata.
	address string
}

// loginArea is a part of an entrance with a login of its own.
type loginArea struct {
	service  string // empty for the mail store
	protocol string // the name at the authority
	scopes   []string
	// subject requires that a token and the lookup name the same unique user ID.
	subject bool
}

// entranceAddress is the resource indicator of an entrance, or nothing without published metadata.
func entranceAddress(settings config.JMAPListenerConfig, path string) []string {
	if !settings.Auth.Bearer.Enabled || !settings.Auth.Bearer.Metadata.Enabled {
		return nil
	}

	return []string{publicOrigin(settings.PublicBaseURL) + path}
}

// newJMAPEntrance collects the mail store and all services with a protocol of their own.
func newJMAPEntrance(settings config.JMAPListenerConfig) entrance {
	bearer := settings.Auth.Bearer
	jmap := entrance{
		name:         Protocol,
		areas:        []loginArea{{protocol: Protocol, scopes: []string{bearer.RequiredScope}, subject: bearer.RequireSubject}},
		resources:    slices.Concat(bearer.AcceptedResources, entranceAddress(settings, pathSession)),
		orConfigured: true,
		address:      pathSession,
	}

	for _, name := range slices.Sorted(maps.Keys(settings.Services)) {
		if service := settings.Services[name]; service.Protocol != "" {
			jmap.areas = append(jmap.areas, loginArea{service: name, protocol: service.Protocol, scopes: service.RequiredScopes, subject: true})
		}
	}

	return jmap
}

// newDAVEntrances returns the open DAV entrances.
func newDAVEntrances(settings config.JMAPListenerConfig) map[endpoint]entrance {
	open := map[endpoint]entrance{}

	for target, dav := range davSettings(settings) {
		open[target] = entrance{
			name:      string(target),
			areas:     []loginArea{{service: string(target), protocol: dav.Protocol, scopes: dav.RequiredScopes, subject: true}},
			resources: slices.Concat(dav.AcceptedResources, entranceAddress(settings, "/"+string(target)+"/")),
			address:   "/" + string(target) + "/",
		}
	}

	return open
}

// davSettings returns the settings of the open DAV entrances.
func davSettings(settings config.JMAPListenerConfig) map[endpoint]config.JMAPDAVEntranceConfig {
	entrances := map[endpoint]config.JMAPDAVEntranceConfig{endpointCalDAV: settings.DAV.CalDAV, endpointCardDAV: settings.DAV.CardDAV}

	maps.DeleteFunc(entrances, func(_ endpoint, dav config.JMAPDAVEntranceConfig) bool { return !dav.Open() })

	return entrances
}

// entrance returns the entrance that an endpoint belongs to.
func (a *authenticator) entrance(target endpoint) entrance {
	if dav, ok := a.dav[target]; ok {
		return dav
	}

	return a.jmap
}

// scopes lists every scope that opens something behind the entrance.
func (e entrance) scopes() []string {
	var all []string

	for _, area := range e.areas {
		for _, scope := range area.scopes {
			if !slices.Contains(all, scope) {
				all = append(all, scope)
			}
		}
	}

	return all
}

// protocols lists the areas' names at the authority after the first.
func (e entrance) protocols() []string {
	var further []string

	for _, area := range e.areas {
		if area.protocol != Protocol && !slices.Contains(further, area.protocol) {
			further = append(further, area.protocol)
		}
	}

	return further
}

// grant opens an area to the principal.
func (p *principal) grant(area loginArea) {
	if area.service == "" {
		p.mail = true
	} else {
		p.services = append(p.services, area.service)
	}
}

// authenticate asks Nauthilus for a decision on one uncached credential.
func (e entrance) authenticate(ctx context.Context, a *authenticator, request *http.Request, cred credential) (principal, authOutcome) {
	switch cred.scheme {
	case schemeBasic:
		return e.authenticateBasic(ctx, a, request, cred)
	case schemeBearer:
		return e.authenticateBearer(ctx, a, request, cred)
	default:
		return principal{}, authOutcomeMalformed
	}
}

// authenticateBasic verifies username and password through the Nauthilus password path. One check tells all areas that
// the password is good for.
func (e entrance) authenticateBasic(ctx context.Context, a *authenticator, request *http.Request, cred credential) (principal, authOutcome) {
	requestContext := a.requestContext(request, e.areas[0].protocol, methodPlain)
	requestContext.Username = cred.username

	// A DAV entrance names its only protocol again, because the authority tells only a caller of this kind over every
	// transport whether the answer may be kept. JMAP alone does not: an older authority would refuse the request.
	result, err := a.cfg.Authenticator.Authenticate(ctx, nauthilus.AuthRequest{
		Context:          requestContext,
		Credential:       cred.secret,
		FurtherProtocols: e.protocols(),
	})

	who, outcome := principalFromResult(result, err, schemeBasic)
	if outcome != authOutcomeAuthenticated {
		return principal{}, outcome
	}

	for _, area := range e.areas {
		// An older authority has checked the first protocol only and names none. The services check the password themselves.
		if len(result.AcceptedProtocols) == 0 || slices.Contains(result.AcceptedProtocols, area.protocol) {
			who.grant(area)
		}
	}

	if !who.mail && len(who.services) == 0 {
		return principal{}, authOutcomeRejected
	}

	return who, authOutcomeAuthenticated
}

// authenticateBearer introspects the token once and looks its account up for every area whose scope it has.
func (e entrance) authenticateBearer(ctx context.Context, a *authenticator, request *http.Request, cred credential) (principal, authOutcome) {
	introspection, err := a.cfg.BearerIntrospector.Introspect(ctx, nauthilus.BearerIntrospectionRequest{
		Context:       a.requestContext(request, Protocol, methodBearer),
		Mechanism:     methodBearer,
		Protocol:      Protocol,
		ListenerName:  a.cfg.ListenerName,
		AuthorityName: a.cfg.AuthorityName,
		BearerToken:   cred.secret,
		Policy:        &nauthilus.BearerPolicy{Resources: e.resources, OrConfigured: e.orConfigured},
	})

	token, outcome := principalFromResult(introspection, err, schemeBearer)
	if outcome != authOutcomeAuthenticated {
		return principal{}, outcome
	}

	lookups := areaLookups{authenticator: a, request: request, account: token.account, subject: introspection.Subject, known: map[string]areaLookup{}}
	who, refusal := principal{account: token.account, scheme: schemeBearer}, authOutcomeScope

	for _, area := range e.areas {
		if !slices.ContainsFunc(area.scopes, func(scope string) bool { return slices.Contains(introspection.Scopes, scope) }) {
			continue
		}

		found, outcome := lookups.find(ctx, area)

		switch {
		case outcome == authOutcomeAuthenticated:
			who.grant(area)

			if area.service == "" {
				who.attributes = found.attributes
			}
		case outcome == authOutcomeTempfail, area.service == "" && outcome == authOutcomeAccountMismatch:
			// An outage is not an absence, and an account that is not the token's is no login.
			return principal{}, outcome
		case refusal != authOutcomeAccountMismatch:
			refusal = outcome
		}
	}

	if !who.mail && len(who.services) == 0 {
		return principal{}, refusal
	}

	return who, authOutcomeAuthenticated
}

// areaLookups finds the account of a token through the search of each protocol, once.
type areaLookups struct {
	authenticator *authenticator
	request       *http.Request
	account       string
	subject       string
	known         map[string]areaLookup
}

// areaLookup is the answer to one search.
type areaLookup struct {
	principal

	subject string
	outcome authOutcome
}

// find looks the account up for one area. The token is authoritative for the identity: the lookup only contributes
// routing attributes and must confirm the same account and subject, never replace them.
func (l areaLookups) find(ctx context.Context, area loginArea) (principal, authOutcome) {
	found, ok := l.known[area.protocol]
	if !ok {
		lookupContext := l.authenticator.requestContext(l.request, area.protocol, methodIdentityLookup)
		lookupContext.Username = l.account

		result, err := l.authenticator.cfg.IdentityLookuper.LookupIdentity(ctx, nauthilus.IdentityLookupRequest{Context: lookupContext})
		found.subject = result.Subject
		found.principal, found.outcome = principalFromResult(result, err, schemeBearer)
		l.known[area.protocol] = found
	}

	if found.outcome != authOutcomeAuthenticated {
		return principal{}, found.outcome
	}

	if found.account != l.account || area.subject && (l.subject == "" || found.subject != l.subject) {
		return principal{}, authOutcomeAccountMismatch
	}

	return found.principal, authOutcomeAuthenticated
}

// challenges returns the WWW-Authenticate values for one refused request. A failure is named only when the refused
// credential was a Bearer token.
func (a *authenticator) challenges(outcome authOutcome, request *http.Request, target endpoint) []string {
	realm := `realm="` + a.cfg.Settings.Auth.Realm + `"`

	values := make([]string, 0, 2)
	if a.basicEnabled && outcome != authOutcomeScope {
		values = append(values, `Basic `+realm+`, charset="UTF-8"`)
	}

	if !a.bearerEnabled {
		return values
	}

	bearer := `Bearer ` + realm

	switch {
	case outcome == authOutcomeScope:
		bearer += `, error="insufficient_scope"`
	case bearerAttempt(request) && (outcome == authOutcomeRejected || outcome == authOutcomeMalformed || outcome == authOutcomeAccountMismatch):
		bearer += `, error="invalid_token"`
	}

	metadata := a.cfg.Settings.Auth.Bearer.Metadata.Enabled
	if metadata || outcome == authOutcomeScope {
		bearer += `, scope="` + strings.Join(a.entrance(target).scopes(), " ") + `"`
	}

	if metadata {
		bearer += `, resource_metadata="` + a.metadataURL(a.entrance(target), request.URL) + `"`
	}

	return append(values, bearer)
}
