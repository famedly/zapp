#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Waits until a Flux HelmRelease has installed a given chart version and is
# Ready; fails with its Ready message if the release fails. Flux's own
# HelmRelease timeout bounds a rollout, Tilt's upsert timeout bounds the rest.
# Ready alone is not enough right after a change: it still describes the
# previous revision until helm-controller has attempted the new generation
# (status.lastAttemptedGeneration; Flux leaves observedGeneration at -1).
#
# Usage: wait-for-release.sh <namespace> <helmrelease> <chart version>

set -eu
ns="$1" name="$2" version="$3"

dir="$(mktemp -d)"
mkfifo "$dir/events"
kubectl -n "$ns" get helmrelease "$name" --watch -o jsonpath='{.metadata.generation}|{.status.lastAttemptedGeneration}|{.status.lastAttemptedRevision}|{.status.conditions[?(@.type=="Ready")].status}{"\n"}' >"$dir/events" &
watch=$!
trap 'kill "$watch" 2>/dev/null; rm -rf "$dir"' EXIT

while IFS='|' read -r generation observed revision ready; do
	if [ "$generation" = "$observed" ] && [ "${revision%%+*}" = "$version" ]; then
		case "$ready" in
		True)
			echo "$ns/$name: $version installed"
			exit 0
			;;
		False)
			kubectl -n "$ns" get helmrelease "$name" -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}' >&2
			echo >&2
			exit 1
			;;
		esac
	fi
done <"$dir/events"
echo "$ns/$name: the watch ended before $version was Ready" >&2
exit 1
