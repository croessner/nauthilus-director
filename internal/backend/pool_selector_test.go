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

package backend

import (
	"context"
	"testing"
)

// TestPoolSelectorFillsInTheShard verifies selection without a shard from the caller.
func TestPoolSelectorFillsInTheShard(t *testing.T) {
	cfg := sameShardBackendsConfig()

	registry, err := NewStaticRegistry(cfg.Director)
	if err != nil {
		t.Fatal(err)
	}

	selector, err := NewPoolSelector(registry, mustRuntimeSelector(t, cfg, fakeSnapshots{}, runtimeSelectionPolicy(true)))
	if err != nil {
		t.Fatal(err)
	}

	request := defaultSelectionRequest("alice@example.test")
	request.ShardTag = ""

	selected, err := selector.SelectInPool(context.Background(), request)
	if err != nil || selected.Identifier == "" || selected.BackendPool != request.BackendPool {
		t.Fatalf("selected %+v, %v", selected, err)
	}

	request.BackendPool = "nowhere"

	if _, err := selector.SelectInPool(context.Background(), request); err == nil {
		t.Fatal("an unknown pool must fail")
	}

	if _, err := NewPoolSelector(nil, nil); err == nil {
		t.Fatal("a selector without inventory must fail")
	}
}
