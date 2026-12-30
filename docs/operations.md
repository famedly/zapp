<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Operations

On the Famedly platform zapp runs as `identity-zapp` in the namespace
`identity`, once per cluster ([Deployment](deployment.md)).

## What it logs

One line per token it is asked with, never the token or the credential.

| Message              | Level | Fields                                                                        |
| -------------------- | ----- | ----------------------------------------------------------------------------- |
| `credential issued`  | info  | `issuer`, `subject`, `type`, `user_id`, `project_id`, `expires_at`, `seconds` |
| `credential refused` | warn  | `reason`, and once they are known the `issuer` and the `seconds` it took      |

`issuer` and `subject` of a refused token are what it claims, not proven.
Garbage collection logs what it deactivates and deletes, and
`garbage collect… failed` when it cannot.

`/healthz` says only that zapp runs: that nobody gets a credential shows in the
log alone. In Loki:

```logql
sum by (cluster) (count_over_time({namespace="identity"} |= "credential refused" [10m])) > 3
```

## When a client gets no credential

| `reason`                                             | Cause                                                                             | What helps                                                                                                  |
| ---------------------------------------------------- | --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `no grant matches the issuer`                        | The issuer is not in `grants`, or is written differently.                         | The [grant's pattern](configuration.md#patterns).                                                           |
| `the grant is for another subject than …`            | Another service account asks.                                                     | The grant's `subject`.                                                                                      |
| `token audience … does not include …`                | The client asked for a token for another URL; a trailing slash counts.            | `config.audience` and the client's `zapp_url`.                                                              |
| `discovery on … failed: …`                           | The issuer does not answer, or its certificate is not trusted.                    | The issuer's `/.well-known/openid-configuration`; `trust.configMap`.                                        |
| `token failed JWKS validation: …`                    | The token is over, or not signed by that issuer.                                  | The client's token volume.                                                                                  |
| `…; refusing to take it over`                        | Someone else holds the account's or project's name. The client gets `name_taken`. | Rename or delete that account or project ([Provisioning](how-it-works.md#provisioning)).                    |
| `…: Zitadel answered 403 …`                          | zapp's service user lacks a role.                                                 | [Its roles](configuration.md#running-it).                                                                   |
| `…: Zitadel answered 5…`, or `error sending request` | Zitadel is down or cannot be reached.                                             | Zitadel. Credentials that were issued keep working until they expire.                                       |
| `too many at once`                                   | More than 32 requests at once.                                                    | Clients try again by themselves. If it goes on, the other lines name the `issuer`; block it at the Gateway. |

If the pod does not start, the last line says why: the configuration is refused,
or zapp cannot sign in to Zitadel. While Zitadel is down Kubernetes starts zapp
again and again, at most 5 minutes apart.

If nothing is logged at all, no request arrives: look at the `HTTPRoute`.

## Changing zapp's key

zapp reads the key of its service user once, at start. After the Secret changed:

```sh
kubectl -n identity rollout restart deployment/identity-zapp
```

Delete the old key in Zitadel once a `credential issued` is logged.

## Going back a version

Revert the pull request that moved the chart's `ref.tag` in platform-gitops.
zapp keeps its state in Zitadel's metadata, and the chart brings its image.
