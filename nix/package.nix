# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: Apache-2.0

{ inputs, ... }: {
  perSystem =
    { config, pkgs, ... }:
    let
      mkZapp =
        rustPlatform:
        rustPlatform.buildRustPackage {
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

          # aws-lc-sys (rustls' crypto) builds its C part with CMake, from its
          # own sources rather than a system library.
          nativeBuildInputs = [ pkgs.cmake ];
          preBuild = ''
            export AWS_LC_SYS_USE_SYSTEM=0
          '';

          # The tests build HTTP clients, which fail without CA certificates.
          nativeCheckInputs = [ pkgs.cacert ];

          # ensure that the flake is always built from a clean tree, so
          # the binary contains the correct commit hash to fulfill AGPL requirements
          env.GIT_COMMIT_HASH = inputs.self.rev;

          meta = {
            description = "Zitadel Automatic Project Provisioner";
            mainProgram = "zapp";
          };
        };
    in
    {
      packages = {
        zapp = mkZapp pkgs.pkgsStatic.rustPlatform;
        default = config.packages.zapp;
      };
    };
}
