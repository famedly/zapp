#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Waits until a Flux HelmRelease has installed a given chart version and is
# Ready; fails with its Ready message if the release fails, or after five
# minutes. Ready alone is not enough right after a change: it still describes
# the previous revision until helm-controller has attempted the new generation
# (status.lastAttemptedGeneration; Flux leaves observedGeneration at -1).
#
# Usage: wait-for-release.sh <namespace> <helmrelease> <chart version>

set -eu
ns="$1" name="$2" version="$3"
deadline=$(($(date +%s) + 300))
while :; do
	state="$(kubectl -n "$ns" get helmrelease "$name" -o jsonpath='{.metadata.generation} {.status.lastAttemptedGeneration} {.status.lastAttemptedRevision} {.status.conditions[?(@.type=="Ready")].status}')"
	set -- $state
	generation="${1:-}" observed="${2:-}" revision="${3:-}" ready="${4:-}"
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
	if [ "$(date +%s)" -ge "$deadline" ]; then
		echo "$ns/$name: $version not Ready after 5 minutes" >&2
		exit 1
	fi
	sleep 2
done
