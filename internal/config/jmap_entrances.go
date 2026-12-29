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

package config

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	// CalDAVProtocol is the name of the CalDAV entrance and its login area.
	CalDAVProtocol = "caldav"
	// CardDAVProtocol is the name of the CardDAV entrance and its login area.
	CardDAVProtocol = "carddav"

	wellKnownPathPrefix = "/.well-known/"
	caldavPathPrefix    = "/" + CalDAVProtocol + "/"
	carddavPathPrefix   = "/" + CardDAVProtocol + "/"

	// jmapMaxLoginAreas is how many further protocols the authority checks a password for at once.
	jmapMaxLoginAreas = 8
)

// JMAPDAVConfig opens the CalDAV and CardDAV entrances of one JMAP listener. An entrance without a pool is closed.
type JMAPDAVConfig struct {
	CalDAV  JMAPDAVEntranceConfig `mapstructure:"caldav" yaml:"caldav,omitempty"`
	CardDAV JMAPDAVEntranceConfig `mapstructure:"carddav" yaml:"carddav,omitempty"`
}

// JMAPDAVEntranceConfig forwards the tree of one entrance, /caldav/ or /carddav/, to a product.
type JMAPDAVEntranceConfig struct {
	BackendPool string `mapstructure:"backend_pool" yaml:"backend_pool,omitempty"`
	// Protocol names the login area at the authority; the default is the name of the entrance.
	Protocol string `mapstructure:"protocol" yaml:"protocol,omitempty"`
	// RequiredScopes lists the scopes of which a token needs one.
	RequiredScopes []string `mapstructure:"required_scopes" yaml:"required_scopes,omitempty"`
	// AcceptedResources lists the resource indicators of which a token needs one. With metadata the address of the
	// entrance is accepted as well.
	AcceptedResources []string `mapstructure:"accepted_resources" yaml:"accepted_resources,omitempty"`
	Timeout           Duration `mapstructure:"timeout" yaml:"timeout,omitempty"`
}

// JMAPBearerMetadataConfig publishes the metadata by which programs find the login server (RFC 9728).
type JMAPBearerMetadataConfig struct {
	Enabled              bool     `mapstructure:"enabled" yaml:"enabled"`
	AuthorizationServers []string `mapstructure:"authorization_servers" yaml:"authorization_servers,omitempty"`
}

// Open reports whether the entrance forwards requests.
func (e JMAPDAVEntranceConfig) Open() bool {
	return e.BackendPool != ""
}

// normalize applies the defaults of both entrances.
func (d JMAPDAVConfig) normalize() JMAPDAVConfig {
	d.CalDAV = d.CalDAV.normalize(CalDAVProtocol)
	d.CardDAV = d.CardDAV.normalize(CardDAVProtocol)

	return d
}

// normalize applies the defaults of an open entrance.
func (e JMAPDAVEntranceConfig) normalize(protocol string) JMAPDAVEntranceConfig {
	e.BackendPool = strings.TrimSpace(e.BackendPool)
	e.Protocol = strings.ToLower(strings.TrimSpace(e.Protocol))
	e.RequiredScopes = trimmedValues(e.RequiredScopes)
	e.AcceptedResources = trimmedValues(e.AcceptedResources)

	if !e.Open() {
		return e
	}

	if e.Protocol == "" {
		e.Protocol = protocol
	}

	if e.Timeout == 0 {
		e.Timeout = NewDuration(jmapDefaultServiceTimeout)
	}

	return e
}

// validateJMAPMetadata requires what the metadata of the entrances consists of.
func validateJMAPMetadata(path string, jmap *JMAPListenerConfig, problems *[]string) {
	metadata := jmap.Auth.Bearer.Metadata
	if !metadata.Enabled {
		return
	}

	if !jmap.Auth.Bearer.Enabled {
		addProblem(problems, path+".enabled requires bearer authentication")
	}

	// The published addresses are made of it, and never of the Host header of a request.
	if parsed, err := url.Parse(jmap.PublicBaseURL); err != nil || parsed.Host == "" || strings.Trim(parsed.Path, "/") != "" {
		addProblem(problems, path+".enabled requires public_base_url without a path")
	}

	if len(metadata.AuthorizationServers) == 0 {
		addProblem(problems, path+".authorization_servers is required")
	}

	for _, server := range metadata.AuthorizationServers {
		if server == "" {
			addProblem(problems, path+".authorization_servers must not contain empty values")

			continue
		}

		validateJMAPPublicBaseURL(path+".authorization_servers", server, problems)
	}
}

// validateJMAPServiceLogin checks the login area of a service.
func validateJMAPServiceLogin(path string, service JMAPServiceConfig, auth JMAPAuthConfig, problems *[]string) {
	if service.Protocol == "" {
		if len(service.RequiredScopes) > 0 {
			addProblem(problems, path+".required_scopes requires a protocol; without one the service belongs to the mail login")
		}

		return
	}

	validateJMAPLoginArea(path, service.Protocol, service.RequiredScopes, auth, problems)

	if service.Protocol == protocolJMAP {
		addProblem(problems, path+".protocol must differ from "+protocolJMAP+", the protocol of the mail login")
	}
}

// loginAreaPattern keeps protocol names usable as an authority protocol and as a part of a cache key.
var loginAreaPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// validateJMAPLoginArea checks a protocol of its own and the scopes that open it.
func validateJMAPLoginArea(path string, protocol string, scopes []string, auth JMAPAuthConfig, problems *[]string) {
	if !loginAreaPattern.MatchString(protocol) {
		addProblem(problems, path+".protocol must consist of 1 to 64 lower-case letters, digits, - and _")
	}

	if auth.Bearer.Enabled && len(scopes) == 0 {
		addProblem(problems, path+".required_scopes is required with bearer authentication")
	}

	for _, scope := range scopes {
		if scope == "" || invalidTokenBindingValue(scope) || strings.ContainsAny(scope, "\"\\") {
			addProblem(problems, path+".required_scopes must contain single printable values")
		}
	}
}

// validateJMAPBlobPrefixes gives every blob ID at most one service.
func validateJMAPBlobPrefixes(path string, services map[string]JMAPServiceConfig, problems *[]string) {
	areas := map[string]struct{}{}

	for name, service := range services {
		if service.Protocol != "" {
			areas[service.Protocol] = struct{}{}
		}

		if service.BlobPrefix == "" {
			continue
		}

		if !jmapServiceNamePattern.MatchString(service.BlobPrefix) {
			addProblem(problems, path+"."+name+".blob_prefix must consist of 1 to 64 letters, digits, - and _")
		}

		for other, another := range services {
			if other != name && another.BlobPrefix != "" && strings.HasPrefix(service.BlobPrefix, another.BlobPrefix) {
				addProblem(problems, path+"."+name+".blob_prefix begins with the one of "+other)
			}
		}
	}

	if len(areas) > jmapMaxLoginAreas {
		addProblem(problems, path+" must not name more than 8 different protocols")
	}
}

// validateJMAPDAV checks the open DAV entrances.
func validateJMAPDAV(path string, listener ListenerConfig, director DirectorConfig, problems *[]string) {
	if listener.JMAP == nil {
		return
	}

	validateJMAPDAVEntrance(path+"."+CalDAVProtocol, listener.JMAP.DAV.CalDAV, listener, director, problems)
	validateJMAPDAVEntrance(path+"."+CardDAVProtocol, listener.JMAP.DAV.CardDAV, listener, director, problems)
}

// validateJMAPDAVEntrance requires a product, a login area and the token policy of one entrance.
func validateJMAPDAVEntrance(path string, entrance JMAPDAVEntranceConfig, listener ListenerConfig, director DirectorConfig, problems *[]string) {
	if !entrance.Open() {
		if entrance.Protocol != "" || len(entrance.RequiredScopes) > 0 || len(entrance.AcceptedResources) > 0 || entrance.Timeout != 0 {
			addProblem(problems, path+".backend_pool is required")
		}

		return
	}

	auth := listener.JMAP.Auth

	requirePositiveDuration(path+".timeout", entrance.Timeout, problems)
	validateJMAPLoginArea(path, entrance.Protocol, entrance.RequiredScopes, auth, problems)
	validateJMAPServicePool(path+".backend_pool", entrance.BackendPool, listener.BackendPool, director, problems)

	if auth.Bearer.Enabled && !auth.Bearer.Metadata.Enabled && len(entrance.AcceptedResources) == 0 {
		addProblem(problems, path+".accepted_resources is required with bearer authentication and without metadata")
	}

	validateAcceptedResources(path, entrance.AcceptedResources, problems)
}

// validateAcceptedResources rejects ambiguous resource indicators.
func validateAcceptedResources(path string, resources []string, problems *[]string) {
	if slices.ContainsFunc(resources, func(resource string) bool { return resource == "" || invalidTokenBindingValue(resource) }) {
		addProblem(problems, path+".accepted_resources must contain single printable values")
	}
}

// ServiceBackends names the backends that only serve pools of JMAP services and DAV entrances. They hold no mailboxes, so
// no account may be placed on their shard.
func (d DirectorConfig) ServiceBackends() map[string]struct{} {
	listeners, services := map[string]bool{}, map[string]bool{}

	for _, listener := range d.Listeners {
		listeners[listener.BackendPool] = true

		if listener.JMAP == nil {
			continue
		}

		services[listener.JMAP.DAV.CalDAV.BackendPool] = true
		services[listener.JMAP.DAV.CardDAV.BackendPool] = true

		for _, service := range listener.JMAP.Services {
			services[service.BackendPool] = true
		}
	}

	only := map[string]struct{}{}

	for name, pool := range d.BackendPools {
		if services[name] && !listeners[name] {
			for _, member := range pool.Backends {
				only[member] = struct{}{}
			}
		}
	}

	for name, pool := range d.BackendPools {
		if listeners[name] || !services[name] {
			for _, member := range pool.Backends {
				delete(only, member)
			}
		}
	}

	return only
}
