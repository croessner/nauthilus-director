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
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	pathWellKnown       = "/.well-known/"
	pathMetadata        = pathWellKnown + "oauth-protected-resource"
	metadataCaching     = "public, max-age=3600"
	headerAllowedOrigin = "Access-Control-Allow-Origin"
)

// resourceMetadata is the description of a protected resource (RFC 9728 section 2).
type resourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	Scopes               []string `json:"scopes_supported"`
	BearerMethods        []string `json:"bearer_methods_supported"`
}

// metadataURL is where the metadata for a request is: for its own address if tokens for that are accepted, else for the
// address of the entrance. The name of the server comes from the configuration.
func (a *authenticator) metadataURL(asked entrance, address *url.URL) string {
	origin, path := publicOrigin(a.cfg.Settings.PublicBaseURL), address.EscapedPath()
	if a.accepted(asked, origin+path) == "" {
		path = asked.address
	}

	return origin + pathMetadata + strings.NewReplacer(`"`, "%22", `\`, "%5C").Replace(path)
}

// accepted returns the resource of an entrance that an address names, or nothing. A slash at the end makes a difference
// except after the name of the server.
func (a *authenticator) accepted(asked entrance, address string) string {
	resources := asked.resources
	if asked.orConfigured {
		resources = append([]string{a.cfg.Settings.Auth.Bearer.RequiredResource}, resources...)
	}

	origin := publicOrigin(a.cfg.Settings.PublicBaseURL)

	for _, resource := range resources {
		if resource != "" && (resource == address || strings.TrimSuffix(resource, "/") == origin && strings.TrimSuffix(address, "/") == origin) {
			return resource
		}
	}

	return ""
}

// describe answers with the metadata of the resource whose path follows the well-known part. Only resources whose tokens
// are accepted have some.
func (h *Handler) describe(writer *statusWriter, request *http.Request, record *requestRecord) {
	var (
		resource string
		scopes   []string
	)

	// An encoded prefix names nothing.
	if path, literal := strings.CutPrefix(request.URL.EscapedPath(), pathMetadata); literal {
		resource, scopes = h.auth.describedResource(path)
	}

	if resource == "" {
		record.setReason(reasonNotFound)
		h.writeProblem(writer, http.StatusNotFound, "not found")

		return
	}

	body, err := encodeJSON(resourceMetadata{
		Resource: resource, AuthorizationServers: h.config.Settings.Auth.Bearer.Metadata.AuthorizationServers,
		Scopes: scopes, BearerMethods: []string{"header"},
	})
	if err != nil {
		record.setReason(reasonUnavailable)
		h.writeProblem(writer, http.StatusInternalServerError, "metadata not written")

		return
	}

	header := writer.Header()
	header.Set(headerContentType, contentTypeJSON)
	header.Set(headerNoSniff, headerNoSniffValue)
	header.Set(headerCacheControl, metadataCaching)
	header.Set(headerAllowedOrigin, "*")
	header.Set(headerContentLength, strconv.Itoa(len(body)))
	writer.WriteHeader(http.StatusOK)

	if request.Method != http.MethodHead {
		_, _ = writer.Write(body)
	}
}

// describedResource returns the resource at a path with the scopes of all entrances that accept it, or nothing.
func (a *authenticator) describedResource(path string) (string, []string) {
	address := publicOrigin(a.cfg.Settings.PublicBaseURL) + path

	var (
		resource string
		scopes   []string
	)

	for _, asked := range []entrance{a.jmap, a.dav[endpointCalDAV], a.dav[endpointCardDAV]} {
		accepted := a.accepted(asked, address)
		if accepted == "" {
			continue
		}

		if resource == "" {
			resource = accepted
		}

		for _, scope := range asked.scopes() {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
	}

	return resource, scopes
}
