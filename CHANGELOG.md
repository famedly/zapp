<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Changelog

What changes for those who run zapp or ask it for credentials. A tag `vX.Y.Z`
publishes its section here as the release's notes.

## Unreleased

### Breaking

- The configuration is `zapp.json` instead of `zapp.toml`. The chart writes it.
- A time span is one whole number and one unit: `7days` and `1h 30m` are
  refused.
- The chart refuses a value it does not know, and `http://` for Zitadel and in
  grants. `renderImage` is gone.
- `RUST_LOG` has no effect any more.

### Added

- Every token zapp gets is logged with what came of it, and a refusal with its
  reason.
- [What to do when a client gets no credential](https://github.com/famedly/zapp/blob/next/docs/operations.md).

### Fixed

- An unsigned token with a deeply nested header no longer ends the process
  ([RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650)).
- A flood no longer kills the pod: more than 32 requests at once are answered
  with `503` and `busy`, and the chart's memory limit is 128 MiB instead of 64.
- A stop no longer cuts off an account that is being made for a client that hung
  up.
- An access token Zitadel refuses before its time is replaced at once.
- An update loses no request, and the pod leaves a dead node after 30 seconds
  instead of 5 minutes.
