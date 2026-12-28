#!/usr/bin/env bash
#
# Copyright (C) 2026 Christian Rößner
#
# SPDX-License-Identifier: AGPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3 of the License.

set -euo pipefail

certs_image="${CERTS_IMAGE:-alpine:3.24}"
golang_image="${GO_IMAGE:-golang:1.26.12-alpine3.24}"

# hash_cmd chooses a local SHA-256 implementation for manifest digest snapshots.
hash_cmd() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum
		return
	fi

	if command -v shasum >/dev/null 2>&1; then
		shasum -a 256
		return
	fi

	printf 'No SHA-256 tool found (sha256sum/shasum).\n' >&2
	exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# manifest_digest validates both release platforms but hashes the original bytes.
manifest_digest() {
	local image="$1" digest
	docker buildx imagetools inspect "$image" --raw > "$tmp/index" || return 1
	jq -es '
		length == 1 and .[0].schemaVersion == 2 and
		(.[0].manifests | map(select(.platform.os == "linux" and
			(.digest | test("^sha256:[a-f0-9]{64}$"))) | .platform.architecture)
			| index("amd64") != null and index("arm64") != null)
	' "$tmp/index" >/dev/null || {
		printf 'Invalid or incomplete multi-platform manifest for %s\n' "$image" >&2
		return 1
	}
	digest="$(hash_cmd < "$tmp/index" | awk '{print $1}')" || return 1
	[[ "$digest" =~ ^[a-f0-9]{64}$ ]] || return 1
	printf 'sha256:%s\n' "$digest"
}

# Publish only a complete pair, even when the second lookup fails.
certs_digest="$(manifest_digest "$certs_image")"
golang_digest="$(manifest_digest "$golang_image")"
printf 'certs_image=%s\ncerts_digest=%s\n' "$certs_image" "$certs_digest"
printf 'golang_image=%s\ngolang_digest=%s\n' "$golang_image" "$golang_digest"
