// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Garbage collection of zapp-managed service accounts and their projects:
//! see docs/how-it-works.md#garbage-collection.

use std::{collections::BTreeSet, sync::Arc};

use time::OffsetDateTime;
use tracing::{info, warn};

use crate::{
	config::GcConfig,
	zitadel::{ManagedAccount, ZitadelClient},
};

/// Which stage garbage collection reached for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
	/// Younger than the soft threshold: nothing to do.
	Fresh,
	/// Older than the soft threshold: deactivate.
	Soft,
	/// Older than the hard threshold: deactivate and delete.
	Hard,
}

/// Picks the stage for an account whose last activity was at `last_active`.
pub fn stage(config: &GcConfig, now: OffsetDateTime, last_active: OffsetDateTime) -> Stage {
	let age = now - last_active;
	if age >= config.hard {
		Stage::Hard
	} else if age >= config.soft {
		Stage::Soft
	} else {
		Stage::Fresh
	}
}

/// Runs garbage collection every `config.interval` until the process ends.
pub async fn run(config: GcConfig, org_ids: BTreeSet<String>, zitadel: Arc<ZitadelClient>) {
	let mut ticker = tokio::time::interval(config.interval);
	ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
	loop {
		ticker.tick().await;
		for org_id in &org_ids {
			if let Err(e) = collect(&config, &zitadel, org_id).await {
				warn!("garbage collection in org {org_id} failed: {e:#}");
			}
		}
	}
}

/// One garbage collection pass over organisation `org_id`. Failures on a
/// single account are logged and do not stop the pass.
pub async fn collect(
	config: &GcConfig,
	zitadel: &ZitadelClient,
	org_id: &str,
) -> anyhow::Result<()> {
	let now = OffsetDateTime::now_utc();
	let accounts = zitadel.list_managed_accounts(org_id).await?;
	for account in accounts {
		if let Err(e) = collect_account(config, zitadel, org_id, &account, now).await {
			warn!(
				"garbage collecting service account {} ({}) failed: {e:#}",
				account.username, account.user_id
			);
		}
	}
	Ok(())
}

async fn collect_account(
	config: &GcConfig,
	zitadel: &ZitadelClient,
	org_id: &str,
	account: &ManagedAccount,
	now: OffsetDateTime,
) -> anyhow::Result<()> {
	// No renewal may revive the account between age check and deletes.
	let _exclusive = zitadel.lock_out_provisioning().await;
	let last_credential = zitadel.last_credential_issued(org_id, &account.user_id).await?;
	let Some(last_active) = last_credential.max(account.created_at) else {
		// Zitadel always reports creation dates; without one there is no
		// safe way to judge age.
		warn!(
			"service account {} ({}) has no creation date; skipping",
			account.username, account.user_id
		);
		return Ok(());
	};

	let stage = stage(config, now, last_active);
	if stage == Stage::Fresh {
		return Ok(());
	}
	info!(
		"service account {} ({}) for issuer {} last active {last_active}: {stage:?} collection",
		account.username, account.user_id, account.origin
	);

	// Deactivate the account first: it is the thing holding credentials.
	if account.active {
		zitadel.deactivate_user(&account.user_id).await?;
		info!("deactivated service account {} ({})", account.username, account.user_id);
	}

	let mut projects = Vec::new();
	for project_id in &account.project_ids {
		let Some(status) = zitadel.project_status(org_id, project_id).await? else {
			continue;
		};
		if status.active {
			zitadel.deactivate_project(org_id, project_id).await?;
			info!("deactivated project {project_id} of {}", account.username);
		}
		projects.push(project_id.as_str());
	}

	if stage == Stage::Hard {
		for project_id in projects {
			zitadel.remove_project(org_id, project_id).await?;
			info!("deleted project {project_id} of {}", account.username);
		}
		zitadel.delete_user(&account.user_id).await?;
		info!("deleted service account {} ({})", account.username, account.user_id);
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use reqwest::StatusCode;
	use serde_json::json;

	use super::*;
	use crate::zitadel::tests::{machine_user, metadata, ok, paths, status, stub};

	fn config() -> GcConfig {
		GcConfig {
			interval: Duration::from_secs(600),
			soft: Duration::from_secs(24 * 3600),
			hard: Duration::from_secs(36 * 3600),
		}
	}

	#[test]
	fn stages_by_age() {
		let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(100 * 3600);
		let at = |hours_ago: u64| now - Duration::from_secs(hours_ago * 3600);
		assert_eq!(stage(&config(), now, at(0)), Stage::Fresh);
		assert_eq!(stage(&config(), now, at(23)), Stage::Fresh);
		assert_eq!(stage(&config(), now, at(24)), Stage::Soft);
		assert_eq!(stage(&config(), now, at(35)), Stage::Soft);
		assert_eq!(stage(&config(), now, at(36)), Stage::Hard);
		assert_eq!(stage(&config(), now, at(1000)), Stage::Hard);
	}

	#[test]
	fn future_activity_is_fresh() {
		let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(100 * 3600);
		assert_eq!(stage(&config(), now, now + Duration::from_secs(3600)), Stage::Fresh);
	}

	/// The calls one pass makes over an account created in 2000 that never got
	/// a credential and records project 1 (gone) and project 2 (active).
	async fn pass(soft: u64, hard: u64) -> Vec<String> {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /v2/users" => ok(json!({"result": [machine_user("10", "zapp/a.example")]})),
			"POST /management/v1/users/10/metadata/_search" => {
				metadata(&[("origin", "https://a.example"), ("creator.1", "1"), ("creator.2", "1")])
			}
			"GET /management/v1/projects/1" => status(StatusCode::NOT_FOUND),
			"GET /management/v1/projects/2" => {
				ok(json!({"project": {"id": "2", "state": "PROJECT_STATE_ACTIVE"}}))
			}
			"POST /management/v1/users/10/pats/_search"
			| "POST /management/v1/users/10/keys/_search"
			| "POST /v2/users/10/deactivate"
			| "POST /management/v1/projects/2/_deactivate"
			| "DELETE /management/v1/projects/2"
			| "DELETE /v2/users/10" => ok(json!({})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;
		let hours = |n: u64| Duration::from_secs(n * 3600);
		let config = GcConfig { interval: hours(1), soft: hours(soft), hard: hours(hard) };
		collect(&config, &zitadel, "1").await.unwrap();
		paths(&calls)
	}

	const DEACTIVATE: [&str; 8] = [
		"POST /v2/users",
		"POST /management/v1/users/10/metadata/_search",
		"POST /management/v1/users/10/pats/_search",
		"POST /management/v1/users/10/keys/_search",
		"POST /v2/users/10/deactivate",
		"GET /management/v1/projects/1",
		"GET /management/v1/projects/2",
		"POST /management/v1/projects/2/_deactivate",
	];

	#[tokio::test]
	async fn soft_collection_only_deactivates() {
		assert_eq!(pass(1, 1_000_000).await, DEACTIVATE);
	}

	#[tokio::test]
	async fn hard_collection_deletes_projects_then_the_account() {
		let deletes = ["DELETE /management/v1/projects/2", "DELETE /v2/users/10"];
		assert_eq!(pass(1, 1).await, [DEACTIVATE.as_slice(), &deletes].concat());
	}
}
