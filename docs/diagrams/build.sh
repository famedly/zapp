#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Draws the pictures with Archify into docs/images.
set -eu
unset CDPATH

cd "$(dirname "$0")/../.."
. docs/diagrams/archify.sh

for picture in overview.architecture issue.sequence zapp.architecture; do
	answer="$(archify export-svg "${picture#*.}" "docs/diagrams/$picture.json" "docs/images/${picture%.*}" --theme both --json)" ||
		{ printf '%s\n' "$answer" >&2 && exit 1; }
done
