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
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

images() {
	helm template test-release "$1" --values "$chart/ci/lint-values.yaml" --set image.tag= 2>&1 |
		tr -d '"' | grep -oE '(image: registry\.famedly\.net/zapp/.*|image\.tag is required)' | sort -u
}

# a published chart brings the image of its commit, a checkout has none
helm package "$chart" --app-version 0123abc --destination "$tmp" >/dev/null
[ "$(images "$tmp"/*.tgz)" = "image: registry.famedly.net/zapp/zapp:0123abc" ] || fail "image: not the one of the chart's commit"
[ "$(images "$chart")" = "image.tag is required" ] || fail "image: a checkout without one is not refused"
