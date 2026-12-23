## SPDX-FileCopyrightText: 2026 Famedly GmbH
##
## SPDX-License-Identifier: Apache-2.0

# managed-by: engineering-standards — do not edit manually.
#
# Regenerate with `nix run .#filegen-activate`.
#
# The workflows that call this pass what it reads in the
# environment, so it takes no arguments and is not useful to
# evaluate by hand.

# Applies this repository's image function for one project to the artefact a
# workflow run has just built.
#
# Every image workflow of ours calls this with `nix build --impure --file`, and
# so can a script that builds the same image locally.
# What it asks for changes from run to run — which project, which artefact,
# which commit — and it arrives in the environment rather than as arguments,
# because an expression that took arguments would have to be assembled as text
# by whatever called it. Being assembled as text is what this file replaces.
let
  # This file sits beside the workflows that call it, so everything it names
  # lives in the checkout one directory up.
  root = ./..;

  # As a git checkout: only the files git tracks, so a run on a developer's
  # machine neither copies build output into the store nor fails on what else
  # lies in the working tree, such as a socket. `shallow` because CI checks
  # out one commit. Escaped, because a checkout's path is not yet a URL.
  url = builtins.replaceStrings [ "%" " " "#" "?" ] [ "%25" "%20" "%23" "%3F" ] (toString root);
  flake = builtins.getFlake "git+file://${url}?shallow=1";

  # Missing values would otherwise surface as an image built without a version
  # or as an error naming an attribute nobody wrote.
  required =
    name:
    let
      value = builtins.getEnv name;
    in
    if value != "" then value else throw "${name} is unset";

  images = builtins.getAttr builtins.currentSystem (builtins.getAttr (required "IMAGE_OUTPUT") flake);

  # Named after the argument it fills: a server image is handed a compiled
  # binary, a web image the directory of files it is to serve. An image built
  # from a package of the flake is handed nothing, and names no artefact.
  artefact =
    let
      name = builtins.getEnv "IMAGE_ARTEFACT";
    in
    if name == "" then { } else { ${name} = root + "/${required "IMAGE_PATH"}"; };
in
builtins.getAttr (required "IMAGE_PROJECT") images (
  artefact
  // {
    # What the run knows about where the image came from. Filled in here
    # rather than asked of every workflow, so that no image of ours ships
    # unlabelled.
    source = required "IMAGE_SOURCE";
    revision = required "IMAGE_REVISION";
    version = required "IMAGE_VERSION";
  }
)
