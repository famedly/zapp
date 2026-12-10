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

## Without a cluster

`examples/mock_client.rs` spins up a local plain-http issuer with an
introspection endpoint on `127.0.0.1` port 0 (a random free port), mints a JWT
with `iss = http://localhost:<port>/`, and optionally exchanges it against a
running zapp:

```sh
cargo run --example mock_client                          # print token, keep serving
cargo run --example mock_client http://127.0.0.1:8080    # full exchange against zapp
```

For zapp to accept it, set `zitadel.account_prefix_http` and configure a grant
with the pattern `http://localhost:*` (see `zapp.example.toml`).
