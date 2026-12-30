<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Working in this repository

Read `docs/how-it-works.md` first: the trust model decides what zapp may do.

This repository's line is `next`. `main` and `dev` belong to famedly/zapp#1;
change them only there.

Before you claim something works, run the checks in `docs/development.md`. A
change to the chart or to how zapp talks to Zitadel also needs `tests/cluster`
(Tilt against platform-gitops' local kind environment), and platform-gitops'
`local/smoke.sh` must pass.

The chart lives in `deploy/chart`, so code and chart change in the same pull
request. `chart.yml` is hand-written; every file marked generated in
`.gitattributes` comes from `flake.nix` and `nix/` through
famedly/engineering-standards (`nix run .#filegen-activate`).

## Invariants

- **Accounts are recognised by `origin` metadata, projects by `creator.*`
  metadata**, not by name or membership, which the account itself can change
  (docs/how-it-works.md, "Trust model"). A name whose metadata points to someone
  else is an error; only an unmarked one, left by an interrupted create, is
  adopted.
- **Every token needs this zapp's own audience**, so it is useless at another
  zapp.
- **`instance_roles` only on grants for an exact `https://` issuer and one
  `subject`.** They reach across every organisation.
- **No OpenSSL**: TLS is rustls (`deny.toml`).
- **The binary carries its commit** (`build.rs`, `GIT_COMMIT_HASH`) for the AGPL
  source link: builds outside git pass it in.
- **Production patterns are `https://`.** `http://` and `*://` exist for local
  tests.

- **At most 32 requests at once** (`REQUESTS_AT_ONCE`): more do not fit into the
  chart's memory limit, and anybody can send them.
- **Never log a token or a credential**, and shorten what an unverified token
  claims.

## Structure

- `src/domain` does not import `src/adapters` or `src/config.rs`; what it needs
  from outside is a trait in `src/domain/ports.rs`.
- Who gets what is decided in `src/domain`; adapters only translate.
- Tests that need domain and adapters together are in `src/tests`, against a
  stubbed Zitadel.

## Writing

- Comments explain the why in one line.
- Docs are for people: short sentences, tables, one place per fact.
- A changed neighbour, part or limit changes the pictures in the same pull
  request (`docs/development.md`, "The pictures").
- What changes for operators or clients goes into `CHANGELOG.md`.
