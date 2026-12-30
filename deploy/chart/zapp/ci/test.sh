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
render "$chart" 'grants[0].subject='
rendered '"subject": ""' || fail "grants: an empty subject does not reach zapp, which refuses it"

# a mistyped value is refused, not ignored; Helm's versions word it differently
for typo in 'grants[0].subjects=x' replicas=2 config.audiences=x config.gc.softly=1h image.pullPolicy=Always trust.configmap.name=x; do
	render "$chart" "$typo"
	grep -qi additional "$tmp/out" || fail "values: $typo is not refused"
done

# neither is what zapp or the network must not get: http, and spans zapp refuses
for wrong in zitadel.url=http://auth.example.com 'grants[0].pattern=http://a.example' config.defaultDuration=7days 'grants[0].duration=1h 30m'; do
	render "$chart" "$wrong"
	grep -qi 'pattern' "$tmp/out" && ! rendered 'kind: Deployment' || fail "values: $wrong is not refused"
done

# the only pod: a new one is ready before it stops, and it leaves a dead node
render "$chart" image.tag=x
[ "$(yq -N 'select(.kind == "Deployment") | .spec.template.spec.containers[0].lifecycle.preStop.sleep.seconds' "$tmp/out")" = 5 ] || fail "deployment: stops before the Gateway knows"
[ "$(yq -N -o=json -I=0 'select(.kind == "Deployment") | .spec.template.spec.tolerations | map([.key, .effect, .tolerationSeconds])' "$tmp/out")" = '[["node.kubernetes.io/not-ready","NoExecute",30],["node.kubernetes.io/unreachable","NoExecute",30]]' ] || fail "deployment: stays on a dead node"
