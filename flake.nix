# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later

{
  description = "Zitadel Automatic Project Provisioner";

  inputs = {
    # The branch of famedly/engineering-standards#121 (Rust images), until it
    # is merged.
    famedly-engineering-standards.url = "github:famedly/engineering-standards/nz/rust-image";

    nixpkgs.follows = "famedly-engineering-standards/nixpkgs";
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
          devShells.default = config.devShells.standards;
          devshells.standards.packages = [
            pkgs.cargo-nextest
            pkgs.kubernetes-helm
          ];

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
            nix.projects."." = { };
          };

          # This repository's line is `next` (main follows famedly/zapp#1):
          # every push there publishes the image tagged `next`.
          githubActions.workflows.rust-image.on.push.branches = lib.mkForce [ "next" ];

          # Rendered by Helm, not by a formatter.
          treefmt.settings.global.excludes = [ "deploy/chart/*/templates/*" ];

          # Hard-wrap markdown prose at 80 columns, like most major Rust
          # projects (and matching rustfmt's comment_width). mdformat
          # runs through the treefmt pre-commit hook, so violations are
          # fixed automatically.
          treefmt = {
            programs.mdformat = {
              enable = true;
              settings.wrap = 80;
              # Tables, which the docs use.
              plugins = ps: [ ps.mdformat-gfm ];
            };

            # Refer to the binary by name so that the generated
            # treefmt.toml does not contain nix store paths. The package
            # is put on PATH through the prek wrapper and the devshell.
            settings.formatter.mdformat.command = "mdformat";
          };

          # After the image is signed, so that a published chart never names an
          # image that does not exist.
          githubActions.workflows.rust-image.jobs.publish.steps = lib.mkAfter [
            {
              # Of a release the versions are the tag's.
              name = "Check the release version";

              if_ = "startsWith(github.ref, 'refs/tags/v')";

              run = ''
                tag="''${GITHUB_REF_NAME#v}"
                cargo="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' Cargo.toml | head -n 1)"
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
