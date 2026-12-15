// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{path::Path, process::Command};

fn main() {
	println!("cargo:rerun-if-env-changed=GIT_COMMIT_HASH");
	if std::env::var("GIT_COMMIT_HASH").is_ok() {
		return;
	}

	let hash = git(&["rev-parse", "HEAD"]).expect("git should output rev");
	println!("cargo:rustc-env=GIT_COMMIT_HASH={hash}");
	// --git-path also finds refs in a linked worktree's common dir.
	let mut watched = vec!["HEAD".to_string()];
	watched.extend(git(&["symbolic-ref", "--quiet", "HEAD"]));
	for name in watched {
		let path = git(&["rev-parse", "--git-path", &name]).expect("git should output a path");
		println!("cargo:rerun-if-changed={path}");
	}
	// Cargo treats a missing watched file as always stale.
	let packed =
		git(&["rev-parse", "--git-path", "packed-refs"]).expect("git should output a path");
	if Path::new(&packed).exists() {
		println!("cargo:rerun-if-changed={packed}");
	}
}

fn git(args: &[&str]) -> Option<String> {
	let mut output = Command::new("git").args(args).output().expect("git command should run");
	output.status.success().then(|| {
		output.stdout.pop_if(|&mut b| b == b'\n');
		String::from_utf8(output.stdout).expect("git output should be UTF-8")
	})
}
