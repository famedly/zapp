<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Deployment

zapp runs once next to each Zitadel, always from this chart:

| Where                                      | Installed by                                                                                                                       |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| platform-gitops' local kind clusters       | HelmRelease `identity-zapp` (`apps/identity/local/zapp`)                                                                           |
| the cloud clusters (platform-gitops `dev`) | the `identity` unit of [platform-charts](https://github.com/famedly/platform-charts), with this chart's values under `zapp.values` |

Account Discovery reaches a data cluster's zapp at its service account issuer's
host under `/zapp/`: set that host in `httpRoute.host`. The
[audience](configuration.md#audience) it sends is exactly the `zapp_url` it
calls, e.g. `https://auth.famedly.dev/zapp/`: set the same in `config.audience`.

## Published

| What  | Where                                         | Tags                                                                |
| ----- | --------------------------------------------- | ------------------------------------------------------------------- |
| Image | `registry.famedly.net/zapp/zapp`              | `next` (pin it as `next@sha256:…`), `pr-<number>`, `vX.Y.Z`         |
| Chart | `oci://registry.famedly.net/zapp/charts/zapp` | `<version>-<branch>.g<commit>`, e.g. `0.1.0-next.g1a2b3c4`; `X.Y.Z` |

`<commit>` is the first 7 characters of the commit hash. For a release, set the
version in `Cargo.toml` and `Chart.yaml`, then push the tag `vX.Y.Z`;
`chart.yml` fails when they differ.

`.github/workflows/rust-image.yml` builds the image for amd64 and arm64 from the
flake's package, signs it and attaches an SBOM; it pushes with its own GitHub
identity. `.github/workflows/chart.yml` lints the chart and publishes it with
the Harbor project's robot account (variable `REGISTRY_USER`, secret
`REGISTRY_PASSWORD`).

## The chart

`deploy/chart/zapp` renders `zapp.toml` from its values and runs zapp with it.
[`values.yaml`](../deploy/chart/zapp/values.yaml) documents every value.

Grants have no `org_id` here: all of them use the organisation from
`organization.configMap`.

On `SIGTERM` zapp finishes the requests it is working on, then stops.
