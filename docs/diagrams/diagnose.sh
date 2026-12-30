#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Serves Archify's diagnosis of the code on top of the picture of zapp's parts,
# on this computer only, until Ctrl+C. Needs Cargo too.
set -eu
unset CDPATH

out="$(mktemp -d)"
cd "$(dirname "$0")/../.."
. docs/diagrams/archify.sh

archify start . --language rust --ir docs/diagrams/zapp.architecture.json --config docs/diagrams/diagnosis.json --out "$out/diagnosis"
