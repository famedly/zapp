# shellcheck shell=sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What build.sh and diagnose.sh share: Archify's pinned version. They source it
# at the repository's root. Needs git and Node.js.

# v3.5.0. From GitHub: npm's package of that name is another project.
version=e34325a0509413d9e69b4c7a51ad7d79e6f28ab8

source="${XDG_CACHE_HOME:-$HOME/.cache}/archify/$version"
if [ ! -e "$source/archify/bin/archify.mjs" ]; then
	git init --quiet "$source"
	git -C "$source" fetch --quiet --depth 1 https://github.com/tt-a1i/archify "$version"
	git -C "$source" checkout --quiet FETCH_HEAD
fi

archify() {
	ARCHIFY_UPDATE_CHECK_DISABLED=1 node "$source/archify/bin/archify.mjs" "$@"
}
