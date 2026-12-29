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

// metadataURL is where the metadata for an address is. The name of the server comes from the configuration.
func (a *authenticator) metadataURL(address *url.URL) string {
	path := strings.NewReplacer(`"`, "%22", `\`, "%5C").Replace(address.EscapedPath())

	return publicOrigin(a.cfg.Settings.PublicBaseURL) + pathMetadata + path
}

// describe answers with the metadata of the resource whose path follows the well-known part. It is the same for all
// below an entrance, but names the address asked for, as RFC 9728 section 3.3 demands.
func (h *Handler) describe(writer *statusWriter, request *http.Request, record *requestRecord) {
	path := strings.TrimPrefix(request.URL.EscapedPath(), pathMetadata)

	resource, scopes := h.describedResource(path, strings.TrimPrefix(request.URL.Path, pathMetadata))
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

// describedResource returns the resource at a path and its scopes, or nothing if there is none.
func (h *Handler) describedResource(escaped string, path string) (string, []string) {
	settings := h.config.Settings
	origin := publicOrigin(settings.PublicBaseURL)

	if path == "" || path == pathTrailingSlash {
		return h.commonResource(origin)
	}

	switch target := h.classify(path); target {
	case endpointSession, endpointAPI, endpointUpload, endpointDownload, endpointEventSource, endpointCalDAV, endpointCardDAV:
		return origin + escaped, h.auth.entrance(target).scopes()
	default:
		return "", nil
	}
}

// commonResource describes the whole server if JMAP accepts tokens for it.
func (h *Handler) commonResource(origin string) (string, []string) {
	bearer := h.config.Settings.Auth.Bearer

	for _, resource := range append([]string{bearer.RequiredResource}, bearer.AcceptedResources...) {
		if strings.TrimSuffix(resource, "/") != origin {
			continue
		}

		scopes := h.auth.jmap.scopes()

		for _, target := range []endpoint{endpointCalDAV, endpointCardDAV} {
			for _, scope := range h.auth.dav[target].scopes() {
				if !slices.Contains(scopes, scope) {
					scopes = append(scopes, scope)
				}
			}
		}

		return resource, scopes
	}

	return "", nil
}
