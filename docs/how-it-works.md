<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# How it works

A client proves that it owns an issuer URL, with a **JWT** signed by that issuer
as bearer token. In exchange, zapp creates in Zitadel a **service account** and
a **project**, makes the account the **project owner**, and returns a credential
for it. With that the client manages its project (applications, roles, grants,
...) through the Zitadel API on its own.

```
client                         zapp                        client's issuer       Zitadel
  |  POST /v1/credentials        |                                |                |
  |  Bearer <self-issued JWT> -> |                                |                |
  |                              | match issuer against grants    |                |
  |                              | check aud                      |                |
  |                              | GET {iss}/.well-known/         |                |
  |                              |   openid-configuration ------> |                |
  |                              | GET <jwks_uri> --------------> |                |
  |                              | check signature, exp, aud, iss |                |
  |                              | check sub against the grant    |                |
  |                              | create service account (409: adopt) ----------> |
  |                              | create project (409: adopt) ------------------> |
  |                              | add PROJECT_OWNER member ---------------------> |
  |                              | create personal access token or key ----------> |
  |  { username, project_id,     |                                |                |
  |    secret | key,             |                                |                |
  |    expires_at } <----------- |                                |                |
```

## Verification

zapp asks only issuers that a [grant](configuration.md#grants) matches. It reads
`{issuer}/.well-known/openid-configuration` and checks the token against the
keys at its `jwks_uri`:

| What               | Must be                                                          |
| ------------------ | ---------------------------------------------------------------- |
| signature          | by one of the issuer's keys, with an asymmetric algorithm        |
| `aud`              | contains zapp's [audience](configuration.md#audience)            |
| `exp`              | present and not over                                             |
| `nbf`              | not in the future, if present                                    |
| `sub`              | the grant's `subject`, if it has one                             |
| discovery `issuer` | the token's `iss`                                                |
| `jwks_uri`         | on the issuer's own origin (scheme, host and port); no redirects |

**Kubernetes service account tokens** fit:

- Point `--service-account-issuer` at an https URL you own and serve the
  discovery documents there publicly.
- Point `--service-account-jwks-uri` at the same host. Otherwise `jwks_uri` has
  the API server's address.
- Get a token with `kubectl create token <sa> --audience=<zapp's audience>`, the
  TokenRequest API or a projected volume.

## API: `POST /v1/credentials[?type=pat|key]`

Header: `Authorization: Bearer <self-issued JWT>`

Query `type` selects the credential:

- `pat` (default): a **personal access token**, an opaque bearer token that is
  used as-is (`Authorization: Bearer <secret>`) until it expires. Zero client
  complexity, but whoever holds it is the service account until expiry.
- `key`: a **machine key**, an RSA private key in Zitadel's JSON key file
  format. The client signs short-lived JWTs with it and exchanges them at
  Zitadel's token endpoint (`urn:ietf:params:oauth:grant-type:jwt-bearer`) for
  access tokens, choosing scopes per request. Only the public key is stored in
  Zitadel, and leaked access tokens die quickly.

The token's `iss` must be a full `https://` URL (or `http://` for testing), not
a bare domain. Its path may hold lower-case letters, digits, `-`, `_` and `.`.

Response `200`:

```json
{
	"issuer": "https://app.famedly.dev/k8s",
	"zitadel_url": "https://auth.example.com/",
	"username": "zapp/app.famedly.dev/k8s",
	"user_id": "312909075212345678",
	"project_id": "312909075287654321",
	"type": "pat",
	"secret": "...",
	"expires_at": "2026-09-18T18:55:00Z"
}
```

With `type=key`, `secret` is replaced by `key`, the JSON key file as an object
(`{"type": "serviceaccount", "keyId": ..., "key": "<PEM-encoded RSA private key>", "userId": ...}`),
ready to be written to disk for Zitadel client libraries.

Either credential acts as the service account `username`, which owns the project
`project_id` (named `username` as well) in the grant's organisation, on the
Zitadel instance at `zitadel_url`.

Errors are JSON, `{"error": "<code>", "message": "..."}`:

| Status | `error`               | When                                                                                |
| ------ | --------------------- | ----------------------------------------------------------------------------------- |
| `400`  | `invalid_query`       | unknown `type`                                                                      |
| `401`  | `missing_token`       | no bearer token                                                                     |
| `401`  | `invalid_token`       | malformed token, unusable `iss` or wrong `aud`; `message` says which                |
| `401`  | `verification_failed` | the check with the issuer failed; only zapp's log has the reason                    |
| `403`  | `issuer_not_entitled` | no grant matches the issuer, or its grant is for another `sub`                      |
| `409`  | `name_taken`          | someone else holds the issuer's account or project name, see [below](#provisioning) |
| `502`  | `zitadel_error`       | Zitadel is unreachable or refused                                                   |

To renew, call the endpoint again. zapp keeps the service account, the project
and everything in it, and issues a new credential. Earlier ones work until they
expire. Do not rename either: the next renewal deletes a renamed project, and
answers `name_taken` after an account rename.

## Provisioning

The steps can run again and at the same time, and end in the same result:

1. **Service account**,
   [named after the issuer](configuration.md#service-account-and-project-names).
   Metadata `origin = <issuer>` marks it as zapp's.
1. **Project** of the same name. Metadata `creator.<project id> = 1` on the
   account records it.
1. **Clean up**: any _other_ project in the account's `creator.*` metadata is
   deleted. An account owns exactly one project.
1. **`PROJECT_OWNER`** for the account, restored if it dropped the role.
1. **Instance roles**, if the grant has `instance_roles`: the account holds
   exactly those.
1. **Credential**, valid for the grant's `duration`. Then zapp deletes the
   account's expired tokens and keys.

If the name exists already, zapp looks at the metadata:

| Name held by    | Adopted, and reactivated if needed, when                               | Otherwise        |
| --------------- | ---------------------------------------------------------------------- | ---------------- |
| service account | its `origin` is this issuer, or it has none                            | `409 name_taken` |
| project         | this account's `creator.*` records it, or no other zapp account's does | `409 name_taken` |
| human user      | never                                                                  | `409 name_taken` |

Zitadel compares names without letter case, and account names across all
organisations. A holder in another organisation is never adopted, nor is one
without metadata whose name differs in letter case.

On `name_taken`, zapp's log says who holds the name. An operator then renames or
deletes that account or project.

## Trust model

The credential acts as the service account. The account holds `PROJECT_OWNER` on
its project, plus the `instance_roles` of its grant. Tested against Zitadel:

| The account can                 | The account cannot                                                                         |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| rename itself                   | write its own metadata (that needs `user.write`; never grant an instance role that has it) |
| rename or delete its project    |                                                                                            |
| drop its own project membership |                                                                                            |

So zapp trusts the metadata, never a name or a membership:

- An account that takes another issuer's name gets nothing from it: zapp answers
  that issuer with `name_taken` instead of adopting the account.
- A project stays in cleanup even when the account leaves it.

Instance roles reach across every organisation: `IAM_OWNER_VIEWER`, for example,
reads all users. That is why they need an
[exact issuer and a subject](configuration.md#grants). Removing them from a
grant does not take them from an existing account: do that by hand. Garbage
collection only deletes accounts that stopped renewing.

## Garbage collection

An issuer that stops renewing is presumed gone. With a `[gc]` section (in the
chart: `config.gc`), zapp regularly checks every account with `origin` metadata
in the grants' organisations. Without the section, nothing is collected.

The age counts from the newest token or key, or from the account's creation if
it has none:

| Age       | e.g.  | What happens                                                                                 |
| --------- | ----- | -------------------------------------------------------------------------------------------- |
| `gc.soft` | `24h` | the service account, then its project, is deactivated; the next request brings both back     |
| `gc.hard` | `36h` | the project, then the service account, is deleted, once an earlier pass has deactivated them |

`gc.soft` must be at least the longest credential lifetime, so no account is
deactivated while its credential is valid. The first pass runs one `gc.interval`
after the start, so clients can renew first after a downtime.

While zapp collects an account, its own requests wait. A second instance does
not, so run only one; a rolling update briefly runs two.
