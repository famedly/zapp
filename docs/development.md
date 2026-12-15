<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Development

`nix develop .#standards` provides the Rust toolchain and prek. Bring
`cargo-nextest` and `helm` yourself.

## Checks

| Check                                                                                         | CI                           |
| --------------------------------------------------------------------------------------------- | ---------------------------- |
| `cargo nextest run --all-targets --all-features`                                              | `tests.yml`                  |
| `cargo clippy --all-targets -- -D warnings`                                                   | `tests.yml`                  |
| `prek run --all-files --stage pre-push`: formatting, REUSE, generated files                   | `check-pre-commit-hooks.yml` |
| `helm lint --strict --values deploy/chart/zapp/ci/lint-values.yaml deploy/chart/zapp`         | `chart.yml`                  |
| `helm template test-release --values deploy/chart/zapp/ci/lint-values.yaml deploy/chart/zapp` | `chart.yml`                  |

The image build runs no tests.

## In a cluster

[`tests/cluster`](../tests/cluster/README.md) runs this checkout in
platform-gitops' local kind environment.
