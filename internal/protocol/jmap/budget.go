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
	"strings"
	"sync"
)

const (
	// maxBudget bounds what requests of one kind reserve at one listener, maxAccountBudget the share
	// of one account.
	maxBudget        = 1 << 30
	maxAccountBudget = 128 << 20
)

// memoryBudget counts the memory that requests may use by account.
type memoryBudget struct {
	mu       sync.Mutex
	used     int64
	accounts map[string]int64
}

// acquire takes size from the budget unless the account or the listener has used it up.
func (b *memoryBudget) acquire(account string, size int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.used+size > maxBudget || b.accounts[account]+size > maxAccountBudget {
		return false
	}

	if b.accounts == nil {
		b.accounts = map[string]int64{}
	}

	b.used += size
	b.accounts[account] += size

	return true
}

// release gives size back.
func (b *memoryBudget) release(account string, size int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.used -= size

	if b.accounts[account] -= size; b.accounts[account] <= 0 {
		delete(b.accounts, account)
	}
}

// reserve takes memory for one request until its end, or answers the client that there is none.
func (h *Handler) reserve(call *clientCall, budget *memoryBudget, size int64) bool {
	account := strings.ToLower(call.who.account)
	if budget.acquire(account, size) {
		call.releases = append(call.releases, func() { budget.release(account, size) })

		return true
	}

	call.record.setReason(reasonTemporaryFailure)
	call.writer.Header().Set(retryAfterHeader, retryAfterSeconds)
	h.writeProblem(call.writer, http.StatusServiceUnavailable, "too many requests at once")

	return false
}

// release returns the memory of a finished request.
func (c *clientCall) release() {
	for _, release := range c.releases {
		release()
	}
}
