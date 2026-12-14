<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Deployment

zapp runs once next to each Zitadel, installed two ways today:

| Where                                      | Installed by                                                                                                                           | Host it is served on |
| ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| platform-gitops' local kind clusters       | this repository's chart, HelmRelease `identity-zapp` (`apps/identity/local/zapp`)                                                      | `httpRoute.host`     |
| the cloud clusters (platform-gitops `dev`) | the `identity` unit of [platform-charts](https://github.com/famedly/platform-charts), with a zapp template of its own (`zapp.enabled`) | `zapp.host`          |

Account Discovery reaches a data cluster's zapp at its service account issuer's
host under `/zapp/`: set that host in the value of the last column.

## Published

| What  | Where                                         | Tags                                                               |
| ----- | --------------------------------------------- | ------------------------------------------------------------------ |
| Image | `registry.famedly.net/zapp/zapp`              | `next` (digest-pinned as `next@sha256:…`), `pr-<number>`, `vX.Y.Z` |
| Chart | `oci://registry.famedly.net/zapp/charts/zapp` | `0.1.0-next.<short sha>`, `0.1.0-<branch>.<short sha>`, `X.Y.Z`    |

`.github/workflows/rust-image.yml` builds the image for amd64 and arm64 from the
flake's package, signs it and attaches an SBOM; it pushes with its own GitHub
identity. `.github/workflows/chart.yml` lints the chart and publishes it with
the Harbor project's robot account (variable `REGISTRY_USER`, secret
`REGISTRY_PASSWORD`).

## The chart

`deploy/chart/zapp` renders `zapp.toml` from its values and runs zapp with it.

| Value                    | What                                                                                                                                  |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| `image.tag`              | required                                                                                                                              |
| `zitadel.url`            | Zitadel's public URL, required                                                                                                        |
| `zitadel.keySecret`      | the Secret with the JSON key of the machine user zapp acts as; an IAM_OWNER when a grant has `instance_roles`                         |
| `organization.configMap` | the ConfigMap with the organisation ID the grants use, e.g. zitadel-operator's output of the first organisation; the pod waits for it |
| `grants`                 | `{pattern, duration?, instance_roles?}`, first match wins ([Configuration](configuration.md#grants))                                  |
| `trust.configMap`        | a CA bundle to trust instead of the image's, for a private CA                                                                         |
| `httpRoute`              | `https://<host><path>`, default path `/zapp/`                                                                                         |
