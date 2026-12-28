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
	"strings"
)

// PoolSelector chooses a backend of a pool without shards, whose backends all serve every account.
type PoolSelector struct {
	registry Registry
	selector Selector
}

// NewPoolSelector combines the inventory with the runtime-aware selection policy.
func NewPoolSelector(registry Registry, selector Selector) (*PoolSelector, error) {
	if registry == nil || selector == nil {
		return nil, newBackendError(ErrorKindConfig, "pool_selector", "registry and selector required", nil)
	}

	return &PoolSelector{registry: registry, selector: selector}, nil
}

// SelectInPool returns an eligible backend; the one shard tag its backends share is filled in.
func (s *PoolSelector) SelectInPool(ctx context.Context, request SelectionRequest) (Backend, error) {
	if s == nil {
		return Backend{}, newBackendError(ErrorKindConfig, "pool_selector", "selector unavailable", nil)
	}

	pool, err := s.registry.Pool(ctx, request.BackendPool)
	if err != nil {
		return Backend{}, err
	}

	if len(pool.Backends) == 0 {
		return Backend{}, newBackendError(ErrorKindNoBackend, "pool_selector", "backend pool is empty", nil)
	}

	member, err := s.registry.Lookup(ctx, pool.Backends[0])
	if err != nil {
		return Backend{}, err
	}

	request.ShardTag = strings.TrimSpace(member.ShardTag)

	result, err := s.selector.Select(ctx, request)
	if err != nil {
		return Backend{}, err
	}

	return result.Backend, nil
}
