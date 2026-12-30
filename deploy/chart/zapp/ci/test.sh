#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests of the chart. Run from anywhere; exits non-zero on the first failed
# assertion.

set -eu

chart="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
	cat "$tmp/out" >&2
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

# render <chart> <value>: the manifests, or helm's error
render() {
	helm template test-release "$1" --values "$chart/ci/lint-values.yaml" --set "$2" >"$tmp/out" 2>&1 || :
}

rendered() {
	grep -qF "$1" "$tmp/out"
}

# a published chart brings the image of its commit, a checkout has none
helm package "$chart" --app-version 0123abc --destination "$tmp" >/dev/null
render "$tmp"/*.tgz image.tag=
rendered 'image: "registry.famedly.net/zapp/zapp:0123abc"' || fail "image: not the one of the chart's commit"
render "$chart" image.tag=
rendered 'image.tag is required' || fail "image: a checkout without one is not refused"

# a grant cannot lose its subject unnoticed: that would let every workload in
render "$chart" 'grants[0].subjct=x'
rendered 'unknown key "subjct"' || fail "grants: an unknown key is not refused"
render "$chart" 'grants[0].subject='
rendered '"subject": ""' || fail "grants: an empty subject does not reach zapp, which refuses it"
