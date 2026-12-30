<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Development

`nix develop` provides everything these checks need.

## Checks

| Check                                                                                    | CI                           |
| ---------------------------------------------------------------------------------------- | ---------------------------- |
| `cargo nextest run --all-targets --all-features`                                         | `tests.yml`                  |
| `cargo clippy --all-targets -- -D warnings`                                              | `tests.yml`                  |
| `prek run --all-files --stage pre-push`: formatting, REUSE, generated files, `deny.toml` | `check-pre-commit-hooks.yml` |
| `helm lint --strict --values deploy/chart/zapp/ci/lint-values.yaml deploy/chart/zapp`    | `chart.yml`                  |
| `sh deploy/chart/zapp/ci/test.sh`                                                        | `chart.yml`                  |

The image build runs the tests again, on the static binary it ships. A new file
that a test loads has to be listed in `nix/package.nix`.

## In a cluster

[`tests/cluster`](../tests/cluster/README.md) runs this checkout in
platform-gitops' local kind environment.

## The pictures

`docs/diagrams/build.sh` draws them into `docs/images` with
[Archify](https://github.com/tt-a1i/archify) (needs Node.js); commit the SVGs.
`picture.yml` fails when they differ.

| File in `docs/diagrams/`     | Holds                                             |
| ---------------------------- | ------------------------------------------------- |
| `overview.architecture.json` | the README's picture                              |
| `issue.sequence.json`        | one request, in [How it works](how-it-works.md)   |
| `zapp.architecture.json`     | zapp's parts, below                               |
| `diagnosis.json`             | which files each part is, and the diagnosis' rule |
| `archify.sh`                 | Archify's version and download, for both scripts  |

The format is in `~/.cache/archify/<version>/archify/SKILL.md`, which `build.sh`
downloads.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/zapp-dark.svg">
  <img src="images/zapp-light.svg" alt="The HTTP API takes a client's token, at most 32 at once. Issuance decides who gets what, has the token check read the issuer's keys, and has provisioning change accounts and projects through the Zitadel client. Garbage collection uses provisioning too.">
</picture>

## The diagnosis

`docs/diagrams/diagnose.sh` looks for cycles, broken layers and complex
functions in the code and shows them on the picture above. Open the address it
prints and click "Code Analysis". Worth a look before a larger change; CI does
not run it.

- A finding is a hint: read the code before you change it.
- No finding proves nothing. Archify 3.5.0 does not see every import, such as
  those of traits, constants and types with a `#[serde(...)]` attribute.
- A new file in `src/` needs a place in `diagnosis.json`.

## A release

1. Set the version in `Cargo.toml` and `Chart.yaml`, and write its section in
   [`CHANGELOG.md`](../CHANGELOG.md).
1. Tag `next` with `vX.Y.Z`. CI publishes the image, the chart and a GitHub
   release with that section and the SBOMs; nothing when the versions differ.
1. Move the chart's `ref.tag` in platform-gitops (`apps/identity`).
