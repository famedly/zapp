<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Deployment

zapp runs once next to each Zitadel.
[platform-gitops](https://github.com/famedly/platform-gitops) installs this
chart as `identity-zapp` and sets its values in `apps/identity`, for local kind
and cloud clusters alike.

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
version from the summary of the workflow run. How to make a release is in
[Development](development.md#a-release).

`.github/workflows/rust-image.yml` builds the image for amd64 and arm64 from the
flake's package, signs it and attaches an SBOM; it pushes with its own GitHub
identity. Then it publishes the chart, which brings the image built from the
same commit: leave `image.tag` unset.

## The chart

`deploy/chart/zapp` renders `zapp.json` from its values and runs zapp with it.
[`values.yaml`](../deploy/chart/zapp/values.yaml) documents every value.

The chart refuses a value it does not know, an `http://` URL or pattern, and a
time span zapp could not read.

It runs one pod, since [garbage collection](how-it-works.md#garbage-collection)
needs a single zapp:

| When                 | What happens                                                                                                     |
| -------------------- | ---------------------------------------------------------------------------------------------------------------- |
| an update            | the new pod is ready before the old one stops; the old one takes requests for 5 more seconds (Kubernetes 1.30)   |
| `SIGTERM`            | zapp finishes its requests, and the account it is making or collecting even if its client is gone, then it stops |
| the node dies        | the pod leaves it after 30 seconds                                                                               |
| more than 32 at once | `503`, before the token is read: more would not fit into the memory limit                                        |
