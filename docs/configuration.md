<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Configuration

## Running it

```sh
zapp [path/to/zapp.toml]    # defaults to ./zapp.toml
```

zapp authenticates against Zitadel as a service user with a private key JSON
file (`zitadel.key_file`). That service user must be able to manage users,
projects and project members in every organisation named by a grant:
`IAM_OWNER`, or `ORG_OWNER` on each of those organisations. If any grant sets
`instance_roles`, it needs `IAM_OWNER`. See
[`zapp.example.toml`](../zapp.example.toml) for all options.

## Grants

Issuer patterns are statically configured as ordered `[[grants]]`; the first
matching pattern wins. A pattern is a full issuer pattern such as
`https://*.famedly.dev/**`: the scheme must match the issuer exactly (`*` for
any scheme), the host part is matched label by label (`*` once per label, `**`
as its own label for any number of labels) with an optional `:port` (or `:*` for
any port), and the path part is matched segment by segment (`*` once per
segment, `/**/` once per path for any number of segments). Each grant names the
Zitadel organisation (`org_id`) to provision in and may set a token `duration`
(humantime syntax such as `"12h"`), falling back to `zitadel.default_duration`.
A grant for an exact issuer may also set `instance_roles` (e.g.
`["IAM_OWNER_VIEWER"]`), see the [trust model](how-it-works.md#trust-model).

Because the scheme is part of the pattern, allowing plain-http issuers is an
explicit opt-in per grant (on top of the `account_prefix_http` opt-in). Only use
`http://` patterns for local testing.

### Service account and project names

A verified issuer maps to the name `<prefix><host>[:<port>][/<path>]` — the
issuer URL with `<scheme>://` replaced verbatim by a prefix — used for both the
service account and its project:

- The prefix is `zitadel.account_prefix_https` for https issuers (default
  `zapp/`) and `zitadel.account_prefix_http` for http issuers. They must differ
  (the prefix is the only place the scheme is encoded), and the http prefix is
  optional — leaving it unset rejects http issuers entirely.
- No separator is inserted between prefix and host: include a trailing `/` (or
  whatever separator is wanted) in the prefix itself.
- Non-default ports are kept; default ports are omitted even when the issuer URL
  spells them out. Trailing slashes are stripped.

Examples (with prefixes `zapp/` and `zapp-insecure/`):
`https://app.famedly.dev/k8s/c1` → `zapp/app.famedly.dev/k8s/c1`,
`http://localhost:39231/` → `zapp-insecure/localhost:39231`.
