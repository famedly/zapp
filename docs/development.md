<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Development

`nix develop` (or direnv) provides the toolchain and the pre-commit hooks.

## Checks

| Check                                                                                 | CI                                      |
| ------------------------------------------------------------------------------------- | --------------------------------------- |
| `cargo nextest run --all-targets --all-features`                                      | `tests.yml`                             |
| `prek run --all-files`: formatting (treefmt, rustfmt included), REUSE                 | `check-pre-commit-hooks.yml`            |
| `helm lint --strict --values deploy/chart/zapp/ci/lint-values.yaml deploy/chart/zapp` | `chart.yml`                             |
| `cargo clippy --all-targets --all-features`                                           | not in CI; run it before a pull request |

## In a cluster

[`tests/cluster`](../tests/cluster/README.md) runs this checkout, image and
chart, in platform-gitops' local kind environment with Tilt. There Account
Discovery is zapp's client: platform-gitops' `local/smoke.sh` and the Customer
Manager's Playwright suite sign in through both clusters' zapps.
