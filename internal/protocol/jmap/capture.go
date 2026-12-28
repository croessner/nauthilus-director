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
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
)

// errCaptureLimit ends the copy of an answer that is larger than the director may hold.
var errCaptureLimit = errors.New("jmap: response too large")

// capture is an in-memory http.ResponseWriter for the answer of one product.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
	limit  int
	// broken marks an answer that ended early or was too large.
	broken bool
}

// newCapture bounds the body of one answer.
func newCapture(limit int) *capture {
	return &capture{header: http.Header{}, limit: limit}
}

// Header returns the captured header.
func (c *capture) Header() http.Header { return c.header }

// WriteHeader keeps the first final status.
func (c *capture) WriteHeader(status int) {
	if c.status == 0 && status >= http.StatusOK {
		c.status = status
	}
}

// Write keeps the body up to the limit.
func (c *capture) Write(payload []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}

	if c.body.Len()+len(payload) > c.limit {
		c.broken = true

		return 0, errCaptureLimit
	}

	return c.body.Write(payload)
}

// fill runs send and notes when the proxy gives up in the middle of the answer.
func (c *capture) fill(send func()) {
	c.broken = aborted(send) || c.broken
}

// aborted runs send and reports that the proxy gave up in the middle of the answer. The proxy does
// that with a panic, because it cannot take back a status it has already written.
func aborted(send func()) (broken bool) {
	defer func() {
		if failure := recover(); failure != nil {
			if err, ok := failure.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
				panic(failure)
			}

			broken = true
		}
	}()

	send()

	return false
}

// contain runs send outside the goroutine of the client's request, where nobody else would stop a
// panic, and reports whether it came to its end.
func contain(send func()) (ended bool) {
	defer func() {
		if failure := recover(); failure != nil {
			slog.Error("jmap service request panicked", "panic", failure, "stack", string(debug.Stack()))
		}
	}()

	_ = aborted(send)

	return true
}

// complete reports a whole answer with status 200.
func (c *capture) complete() bool {
	return c.status == http.StatusOK && !c.broken
}

// passOn writes a captured answer that is no usable JMAP document to the client; one that is not
// even a complete refusal becomes 502.
func (h *Handler) passOn(writer http.ResponseWriter, c *capture) {
	if c == nil || c.broken || c.status == 0 || c.status == http.StatusOK {
		h.writeProblem(writer, http.StatusBadGateway, "backend answer not usable")

		return
	}

	copyHeader(writer.Header(), c.header)
	writer.WriteHeader(c.status)
	_, _ = writer.Write(c.body.Bytes())
}

// copyHeader adds every field of one header to another.
func copyHeader(to http.Header, from http.Header) {
	for name, values := range from {
		to[name] = append([]string(nil), values...)
	}
}
