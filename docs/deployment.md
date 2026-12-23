<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Deployment

zapp runs once next to each Zitadel. The `identity` unit of
[platform-charts](https://github.com/famedly/platform-charts) installs this
chart as `identity-zapp`. platform-gitops sets its values under `zapp.values` in
`apps/identity`, for local kind and cloud clusters alike.

Account Discovery reaches a data cluster's zapp at its service account issuer's
host under `/zapp/`: set that host in `httpRoute.host`. The
[audience](configuration.md#audience) it sends is exactly the `zapp_url` it
calls, e.g. `https://k8s.data-1.hcloud.famedly.dev/zapp/`: set the same in
`config.audience`.

## Published

| What  | Where                                         | Tags                                                                  |
| ----- | --------------------------------------------- | --------------------------------------------------------------------- |
| Image | `registry.famedly.net/zapp/zapp`              | `next`, `pr-<number>`, `vX.Y.Z`, and the full SHA of the built commit |
| Chart | `oci://registry.famedly.net/zapp/charts/zapp` | `<version>-<branch>.g<commit>`, e.g. `0.1.0-next.g1a2b3c4`; `X.Y.Z`   |

`<commit>` is the first 7 characters of the built commit's hash. For a pull
request that is GitHub's merge commit, not the branch head: take the chart
version from the summary of the workflow run. For a release, set the version in
`Cargo.toml` and `Chart.yaml`, then push the tag `vX.Y.Z`; nothing is published
when they differ.

`.github/workflows/rust-image.yml` builds the image for amd64 and arm64 from the
flake's package, signs it and attaches an SBOM; it pushes with its own GitHub
identity. Then it publishes the chart, which brings the image built from the
same commit: leave `image.tag` unset.

## The chart

`deploy/chart/zapp` renders `zapp.toml` from its values and runs zapp with it.
[`values.yaml`](../deploy/chart/zapp/values.yaml) documents every value.

On `SIGTERM` zapp finishes the requests it is working on, then stops.
