# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later

{
  description = "Zitadel Automatic Project Provisioner";

  inputs = {
    # The branch of famedly/engineering-standards#121 (Rust images), until it
    # is merged.
    famedly-engineering-standards.url = "github:famedly/engineering-standards/nz/rust-image";

    # Inputs of our own, which the standards follow: Renovate does not update
    # what is locked over there.
    nixpkgs.url = "https://channels.nixos.org/nixos-26.11/nixexprs.tar.zst";
    famedly-engineering-standards.inputs.nixpkgs.follows = "nixpkgs";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
    famedly-engineering-standards.inputs.rust-overlay.follows = "rust-overlay";

    flake-parts.follows = "famedly-engineering-standards/flake-parts";
  };

  outputs =
    { famedly-engineering-standards, flake-parts, ... }@inputs:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        famedly-engineering-standards.flakeModules.default

        ./nix/package.nix
        ./nix/workflows/tests.nix
      ];

      systems = famedly-engineering-standards.lib.famedlySystems;

      # The public cache: this repository is public.
      famedly.standards.ci.binaryCache.name = "famedly-oss";

      perSystem =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        {
          # Everything docs/development.md needs. Not the `rust` shell CI uses:
          # on macOS it cannot link (no libiconv).
          devshells.standards.packages = [
            pkgs.cargo-nextest
            pkgs.kubernetes-helm
            pkgs.yq-go
          ]
          # macOS links with the host's compiler.
          ++ lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.stdenv.cc;

          famedly.standards = {
            rust.projects."." = {
              # As before the standards moved their default to 100.
              rustfmt.settings.comment_width = 80;
              # The image .github/workflows/rust-image.yml builds and pushes:
              # zapp as entrypoint, on the CA certificates.
              image = {
                enable = true;
                name = "zapp";
                package = config.packages.zapp;
                nightlyRegistry = "registry.famedly.net/zapp";
                releaseRegistry = "registry.famedly.net/zapp";
              };
            };
          };

          # A version tag gets a release, with its section of CHANGELOG.md and the
          # image's SBOMs.
          famedly.standards.release.enable = true;

          # What deny.toml forbids stays out of Cargo.lock.
          prek-pre-commit = {
            package.runtimePkgs = [ pkgs.cargo-deny ];

            workspaces.".".repos = [
              {
                repo = "local";

                hooks = [
                  {
                    id = "cargo-deny";
                    name = "cargo-deny";
                    description = "Keep OpenSSL and foreign sources out of the dependencies";

                    entry = "cargo-deny";
                    args = [
                      "--locked"
                      "check"
                      "bans"
                      "sources"
                    ];
                    pass_filenames = false;

                    language = "system";
                    files.glob = "{Cargo.toml,Cargo.lock,deny.toml}";
                  }
                ];
              }
            ];
          };

          # This repository's line is `next` (main follows famedly/zapp#1):
          # every push there publishes the image tagged `next`.
          githubActions.workflows.rust-image.on.push.branches = lib.mkForce [ "next" ];

          # Rendered by Helm, not by a formatter.
          treefmt.settings.global.excludes = [ "deploy/chart/*/templates/*" ];

          # Like rustfmt's comment_width.
          treefmt.settings.formatter.prettier.options = [
            "--prose-wrap"
            "always"
          ];

          # Before the image is published: publish needs build.
          githubActions.workflows.rust-image.jobs.build.steps = lib.mkAfter [
            {
              # Of a release the versions are the tag's.
              name = "Check the release version";

              if_ = "startsWith(github.ref, 'refs/tags/v')";

              run = ''
                tag="''${GITHUB_REF_NAME#v}"
                cargo="$(yq -p toml -oy .package.version Cargo.toml)"
                version="$(yq .version deploy/chart/zapp/Chart.yaml)"
                status=0
                if [ "$version" != "$tag" ]; then
                  echo "::error file=deploy/chart/zapp/Chart.yaml::version $version is not the tag's $tag"
                  status=1
                fi
                if [ "$cargo" != "$tag" ]; then
                  echo "::error file=Cargo.toml::version $cargo is not the tag's $tag"
                  status=1
                fi
                exit "$status"
              '';
            }
          ];

          # After the image is signed, so that a published chart never names an
          # image that does not exist.
          githubActions.workflows.rust-image.jobs.publish.steps = lib.mkAfter [
            {
              # What the chart below names as its appVersion.
              name = "Tag the image with its commit";

              shell = "nix shell --inputs-from . nixpkgs#skopeo --command bash -e {0}";

              env.IMAGE = "registry.famedly.net/zapp/zapp";

              run = ''
                skopeo copy --all --preserve-digests \
                  "docker://$IMAGE@$(cat digests/list)" "docker://$IMAGE:$GITHUB_SHA"
              '';
            }
            {
              name = "Publish the chart";

              env = {
                CHARTS = "oci://registry.famedly.net/zapp/charts";
                BRANCH = "\${{ github.head_ref || github.ref_name }}";
              };

              # helm comes with the runner image and logs in as Docker does.
              run = ''
                chart=deploy/chart/zapp
                helm lint --strict --values "$chart/ci/lint-values.yaml" "$chart"
                sh "$chart/ci/test.sh"
                case "$GITHUB_REF" in
                  refs/tags/v*) version="''${GITHUB_REF_NAME#v}" ;;
                  # g: a short SHA of digits with a leading 0 would be no valid version.
                  *) version="$(yq .version "$chart/Chart.yaml")-''${BRANCH//[^A-Za-z0-9-]/-}.g''${GITHUB_SHA::7}" ;;
                esac
                helm package "$chart" --version "$version" --app-version "$GITHUB_SHA" --destination "$RUNNER_TEMP"
                helm push "$RUNNER_TEMP/zapp-$version.tgz" "$CHARTS"
                echo "Pushed \`$CHARTS/zapp:$version\`" >>"$GITHUB_STEP_SUMMARY"
              '';
            }
          ];
        };
    };
}
