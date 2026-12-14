<!--
SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# zapp — Zitadel Automatic Project Provisioner

Issuer-based self-service provisioning of [Zitadel](https://zitadel.com/)
projects: a client proves it owns a granted issuer, such as a Kubernetes
cluster's service account issuer, and gets a service account and project in
Zitadel with a short-lived credential for it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/system-overview-dark.png">
  <img src="docs/images/system-overview.png" alt="A client presents a token of its own issuer to zapp. zapp verifies the token at that issuer and creates a project and a service account in Zitadel. The client gets a credential for it and uses Zitadel itself.">
</picture>

On the Famedly platform zapp runs next to every Zitadel. Account Discovery is
its client: it reads users across organisations with the credential zapp issues
to the control cluster's issuer.

## Quick start

zapp runs in the local kind environment of
[platform-gitops](https://github.com/famedly/platform-gitops), next to both
clusters' Zitadels: `local/up.sh` there, then `local/smoke.sh`, in which Account
Discovery reaches data-1's Zitadel through data-1's zapp.
[Development](docs/development.md) has the details.

## Documentation

| Read                                   | to learn                                                                 |
| -------------------------------------- | ------------------------------------------------------------------------ |
| [How it works](docs/how-it-works.md)   | verification, the API, provisioning, the trust model, garbage collection |
| [Configuration](docs/configuration.md) | running it, grants and their patterns, account names                     |
| [Deployment](docs/deployment.md)       | the chart, where chart and image are published                           |
| [Development](docs/development.md)     | checks, testing in a kind cluster                                        |

## License

AGPL-3.0-or-later, see [LICENSES](LICENSES).
