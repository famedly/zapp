# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: Apache-2.0

{ config, ... }:
let
  inherit (config.famedly.standards.ci) steps;
  devshell = "nix develop .#rust --command bash -e {0}";
in
{
  perSystem.githubActions.workflows.tests = {
    name = "Run tests";

    permissions.contents = "read";

    on.pullRequest = {
      branches = [ "**" ];
      types = [
        "opened"
        "reopened"
        "synchronize"
        "ready_for_review"
      ];
    };
    on.mergeGroup = { };

    concurrency = {
      group = "\${{ github.workflow }}-\${{ github.ref }}";
      cancelInProgress = true;
    };

    jobs.nextest = {
      runsOn = "ubuntu-26.04-arm";

      timeoutMinutes = 30;

      steps =
        steps.checkout
        ++ steps.installNix
        ++ [
          {
            name = "Run tests";
            shell = devshell;
            run = "cargo nextest run --all-targets --all-features";
          }
          {
            name = "Run clippy";
            shell = devshell;
            run = "cargo clippy --all-targets -- -D warnings";
          }
        ];
    };
  };
}
