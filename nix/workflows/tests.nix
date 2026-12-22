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
    # Leaves the cache a pull request starts from.
    on.push.branches = [ "next" ];

    concurrency = {
      group = "\${{ github.workflow }}-\${{ github.ref }}";
      cancelInProgress = true;
    };

    jobs.nextest = {
      runsOn = "ubuntu-26.04-arm";

      timeoutMinutes = 30;

      steps = steps.setup ++ [
        {
          # What cargo built from these lockfiles before.
          uses = "actions/cache@27d5ce7f107fe9357f9df03efb73ab90386fccae";
          with_ = {
            path = ''
              ~/.cargo/registry
              ~/.cargo/git
              target
            '';
            key = "tests-\${{ runner.os }}-\${{ runner.arch }}-\${{ hashFiles('Cargo.lock', 'flake.lock') }}";
          };
        }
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
