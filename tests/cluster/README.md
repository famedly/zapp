<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Testing in a cluster

Runs this checkout, binary and chart, where zapp really runs: next to Zitadel in
the identity namespace, with Account Discovery as its client. It uses the local
kind environment of
[platform-gitops](https://github.com/famedly/platform-gitops), cluster `control`
or `data-1`.

## Run

Needs Docker, kind, kubectl, helm and Tilt, and rustup and Nix for the image.
kind must not be older than the one in platform-gitops' flake, which built the
clusters: an older one cannot load the image into their nodes.

```sh
# once, in the platform-gitops checkout
local/up.sh
# here
tilt up --context kind-data-1 --file tests/cluster/Tiltfile
```

On every change to `src/` or `deploy/chart/`, Tilt:

1. takes the `HelmRelease` `identity`, the identity chart that renders zapp's
   release `identity-zapp`, out of platform-gitops' control, with the Flux
   annotation `kustomize.toolkit.fluxcd.io/reconcile: disabled`;
1. builds the image and loads it into the cluster (`build-image.sh`): the one CI
   publishes, around a binary cargo compiles on this machine, so a change costs
   a recompile of what changed and not a build from scratch;
1. pushes the chart to the local registry;
1. sets both in the identity chart's values (`zapp.version`,
   `zapp.values.image`), and waits until Flux has installed them
   (`wait-for-release.sh`).

Flux installs it with platform-gitops' values, so the test covers the binary,
the chart and its configuration together.

`tilt down --context kind-data-1 --file tests/cluster/Tiltfile`, with the
context of `tilt up`, hands the `HelmRelease` back to platform-gitops, which
restores its chart and image. While Tilt runs, platform-gitops changes nothing
else in the identity chart's values either.

## End to end

zapp has no client of its own here: Account Discovery is one. It signs in
through both clusters' zapps. platform-gitops' `local/smoke.sh` and the Customer
Manager's Playwright suite both test that.
