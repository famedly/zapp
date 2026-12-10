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

      perSystem =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        {
          # This is a Rust project, so default to the Rust devshell.
          devShells.default = config.devShells.rust;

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

          # Check licensing information (SPDX headers and REUSE.toml)
          # against the REUSE specification. This runs in CI through
          # the check-pre-commit-hooks workflow.
          prek-pre-commit = {
            package.runtimePkgs = [ pkgs.reuse ];

            workspaces.".".repos = [
              {
                repo = "local";
                hooks = [
                  {
                    id = "reuse";
                    name = "reuse";
                    description = "Check licensing info for REUSE compliance";
                    pass_filenames = false;

                    entry = "reuse lint";
                    language = "system";
                  }
                ];
              }
            ];
          };
        };
    };
}
