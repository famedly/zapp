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

The image build runs the tests again, on the static binary it ships.

## In a cluster

[`tests/cluster`](../tests/cluster/README.md) runs this checkout in
platform-gitops' local kind environment.
