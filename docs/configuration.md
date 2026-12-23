<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Configuration

## Running it

```sh
zapp [path/to/zapp.toml]    # defaults to ./zapp.toml
```

[`zapp.example.toml`](../zapp.example.toml) shows all options. zapp refuses to
start on an unknown key.

zapp signs in to Zitadel as a service user, with the private key JSON file in
`zitadel.key_file`. That service user needs one of these roles:

| Role                                    | Enough when                    |
| --------------------------------------- | ------------------------------ |
| `ORG_OWNER` on every `org_id` in grants | no grant sets `instance_roles` |
| `IAM_OWNER`                             | always                         |

## Audience

`verification.audience` is required. Every token must carry it in `aud`, letter
for letter: a trailing slash counts.

Give each zapp its own value: its public URL as clients call it, e.g.
`https://auth.famedly.dev/zapp/`. Then a token sent to one zapp is useless at
another.

## Grants

`[[grants]]` is an ordered list. The first grant whose pattern matches the
issuer decides.

| Key              | What                                                                                           |
| ---------------- | ---------------------------------------------------------------------------------------------- |
| `pattern`        | the issuers it is for, see [Patterns](#patterns)                                               |
| `org_id`         | the Zitadel organisation for the service account and project                                   |
| `duration`       | how long a credential is valid, e.g. `"12h"`; default: `zitadel.default_duration`              |
| `subject`        | the only `sub` the token may carry; without it, every workload of the issuer gets this account |
| `instance_roles` | roles on the whole Zitadel instance, e.g. `["IAM_OWNER_VIEWER"]`                               |

A token with another `sub` gets `403`; later grants are not tried. zapp refuses
to start when an earlier grant matches the issuer of an exact pattern with a
`subject`: the `subject` would never be checked.

`instance_roles` [reach across every organisation](how-it-works.md#trust-model).
zapp only starts with them when the grant

- has a `subject`, and
- has an exact `https://` pattern, without `*`.

### Patterns

A pattern is a full issuer URL with wildcards, such as
`https://*.famedly.dev/**`. It is lower case, with IDN hosts as punycode.

| Part   | Wildcards                                                                          | Left out                     |
| ------ | ---------------------------------------------------------------------------------- | ---------------------------- |
| scheme | `*`: https and http                                                                | not allowed                  |
| host   | `*`: any characters in one label, once per label; `**`: any number of labels       | not allowed                  |
| port   | `*`: any port                                                                      | only the default port        |
| path   | `*`: any characters in one segment, once per segment; `**`: any number of segments | only the issuer without path |

- `**` stands alone between dots or slashes, once in the host and once in the
  path. It also matches nothing: `**.famedly.dev` includes `famedly.dev`.
- For any path, end the pattern with `/**`.
- Leave the default port out: `https://` with `:443` is refused.

Only use `http://` and `*://` for local testing: both let in plain-http issuers,
whose proof of ownership can be spoofed on the network. They also need
`zitadel.account_prefix_http`.

### Service account and project names

The service account and its project have the same name: the issuer URL with a
prefix instead of `<scheme>://`.

| Issuer                           | Prefix                                             | Name                            |
| -------------------------------- | -------------------------------------------------- | ------------------------------- |
| `https://app.famedly.dev/k8s/c1` | `account_prefix_https = "zapp/"`, the default      | `zapp/app.famedly.dev/k8s/c1`   |
| `http://localhost:39231/`        | `account_prefix_http = "zapp-insecure/"`, optional | `zapp-insecure/localhost:39231` |

- Neither prefix may start with the other: only the prefix tells the schemes
  apart.
- zapp adds no separator, so end the prefix with one, e.g. `/`.
- Default ports and trailing slashes are dropped.
