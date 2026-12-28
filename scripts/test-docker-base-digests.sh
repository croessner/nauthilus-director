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

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" CERTS_IMAGE=certs GO_IMAGE=builder
export fixture="$tmp/index"
jq -cn '{schemaVersion:2, manifests: (["amd64","arm64"] | map({
  platform:{os:"linux", architecture:.}, digest:("sha256:" + ("a"*64))
}))}' > "$fixture"
cat > "$tmp/docker" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ "$*" == "buildx imagetools inspect $4 --raw" ]]
if [[ "$4" == "$target" ]]; then
  case "$mode" in
    failed) cat "$fixture"; exit 1 ;;
    empty) exit 0 ;;
    partial) printf '{"schemaVersion":'; exit 0 ;;
    missing) jq 'del(.manifests[1])' "$fixture"; exit 0 ;;
  esac
fi
cat "$fixture"
MOCK
chmod +x "$tmp/docker"
export target mode
for target in certs builder; do
	for mode in failed empty partial missing; do
		if ./scripts/docker-base-digests.sh > "$tmp/results" 2>"$tmp/errors" || [[ -s "$tmp/results" ]]; then
			echo "Unexpected digest output or success for $target ($mode)" >&2
			exit 1
		fi
	done
done
mode=valid
digest="sha256:$(shasum -a 256 < "$fixture" | awk '{print $1}')"
printf 'certs_image=certs\ncerts_digest=%s\ngolang_image=builder\ngolang_digest=%s\n' "$digest" "$digest" > "$tmp/expected"
./scripts/docker-base-digests.sh > "$tmp/results"
diff -u "$tmp/expected" "$tmp/results"
