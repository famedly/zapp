# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: Apache-2.0

{ inputs, ... }: {
  perSystem = { config, pkgs, ... }: {
    packages = {
      zapp = pkgs.pkgsStatic.rustPlatform.buildRustPackage {
        pname = "zapp";
        version = (pkgs.lib.importTOML ../Cargo.toml).package.version;

        src = pkgs.lib.fileset.toSource {
          root = ../.;
          fileset = pkgs.lib.fileset.unions [
            ../Cargo.toml
            ../Cargo.lock
            ../build.rs
            ../src
          ];
        };

        cargoLock.lockFile = ../Cargo.lock;

        # aws-lc-sys (rustls' crypto) builds from its own sources, not a
        # system library.
        preBuild = ''
          export AWS_LC_SYS_USE_SYSTEM=0
        '';

        # The tests run in .github/workflows/tests.yml, not in the image build.
        doCheck = false;

        # ensure that the flake is always built from a clean tree, so
        # the binary contains the correct commit hash to fulfill AGPL requirements
        env.GIT_COMMIT_HASH = inputs.self.rev;

        meta = {
          description = "Zitadel Automatic Project Provisioner";
          mainProgram = "zapp";
        };
      };
      default = config.packages.zapp;
    };
  };
}
