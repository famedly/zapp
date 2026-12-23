#!/bin/sh
# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Builds the image CI publishes, around a binary compiled on this machine, and
# tags it for Tilt.
#
# CI builds the binary as a Nix package, from scratch, which takes minutes.
# Here cargo recompiles what changed and cargo-zigbuild links it for Linux,
# statically, so the same binary runs in the cluster whatever this machine is.
# The image around it is the one .github/build-image.nix describes for CI, so
# what is tested here differs from what ships in how the binary was compiled
# and in nothing else.
#
# Usage: build-image.sh <image reference>

set -eu
cd "$(dirname "$0")/../.."

case "$(uname -m)" in
arm64 | aarch64) target=aarch64-unknown-linux-musl ;;
*) target=x86_64-unknown-linux-musl ;;
esac

# cargo and the compiler are rustup's, at the version of the engineering
# standards' toolchain that CI compiles with; not a rust-toolchain.toml, which
# would change the toolchain of every other rustup user of this checkout. Only
# what links for Linux comes from the flake's nixpkgs.
toolchain="$(nix eval --raw .#famedly-rust-build-toolchain.version)"
rustup toolchain install "$toolchain" --profile minimal --target "$target"
RUSTUP_TOOLCHAIN="$toolchain" nix shell --inputs-from . nixpkgs#cargo-zigbuild nixpkgs#zig \
	--command cargo zigbuild --release --target "$target"

image="$(
	IMAGE_OUTPUT=rustImages IMAGE_PROJECT=. \
		IMAGE_ARTEFACT=binary IMAGE_PATH="target/$target/release/zapp" \
		IMAGE_SOURCE=https://github.com/famedly/zapp \
		IMAGE_REVISION="$(git rev-parse HEAD)" IMAGE_VERSION=tilt \
		nix build --impure --no-link --print-out-paths --file .github/build-image.nix
)"

"$image" | docker load
docker tag zapp:latest "$1"
