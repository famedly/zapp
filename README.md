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
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.svg">
  <img src="docs/images/overview-light.svg" alt="A client presents a token of its own issuer to zapp. zapp verifies the token at that issuer and creates a project and a service account in Zitadel. The client gets a credential for it and uses Zitadel itself.">
</picture>

On the Famedly platform zapp runs next to every Zitadel. Account Discovery is
its client: it reads users across organisations with the credential zapp issues
to the control cluster's issuer.

## Quick start

[tests/cluster](tests/cluster/README.md) runs this checkout next to a Zitadel in
a local kind cluster.

## Documentation

| Read                                   | to learn                                                                   |
| -------------------------------------- | -------------------------------------------------------------------------- |
| [How it works](docs/how-it-works.md)   | verification, the API, provisioning, the trust model, garbage collection   |
| [Configuration](docs/configuration.md) | running it, the audience, grants and their patterns, account names         |
| [Deployment](docs/deployment.md)       | the chart, where chart and image are published                             |
| [Operations](docs/operations.md)       | the log, what to do when a client gets no credential, going back a version |
| [Development](docs/development.md)     | the checks, the pictures, a release                                        |

What changes for those who run zapp or call it is in the
[changelog](CHANGELOG.md).

## License

AGPL-3.0-or-later, see [LICENSES](LICENSES).
