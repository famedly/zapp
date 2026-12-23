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
	/// Older than the hard threshold: delete, once an earlier pass has
	/// deactivated it.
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
	// Not at once: after a downtime of zapp, clients get to renew first.
	let start = tokio::time::Instant::now() + config.interval;
	let mut ticker = tokio::time::interval_at(start, config.interval);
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
	let who = format!(
		"service account {} ({}) for issuer {}, last active {last_active}",
		account.username, account.user_id, account.origin
	);
	// Read under the lock: a renewal may have recorded another one meanwhile.
	let project_ids = zitadel.recorded_projects(org_id, &account.user_id).await?;

	if stage == Stage::Hard && !account.active {
		for project_id in &project_ids {
			zitadel.remove_project(org_id, project_id).await?;
			info!("deleted project {project_id} of {who}");
		}
		zitadel.delete_user(&account.user_id).await?;
		info!("deleted {who}");
		return Ok(());
	}

	// Deactivate the account first: it is the thing holding credentials.
	if account.active {
		zitadel.deactivate_user(&account.user_id).await?;
		info!("deactivated {who}");
	}
	for project_id in &project_ids {
		if zitadel.project_active(org_id, project_id).await? == Some(true) {
			zitadel.deactivate_project(org_id, project_id).await?;
			info!("deactivated project {project_id} of {who}");
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use reqwest::StatusCode;
	use serde_json::{Value, json};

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

	/// The calls one pass makes over an account in `state`, created in 2000,
	/// whose tokens are `pats` and which records project 1 (gone) and project 2
	/// (active).
	async fn pass(state: &'static str, pats: Value, soft: u64, hard: u64) -> Vec<String> {
		let (zitadel, calls) = stub(move |call, _| match call {
			"POST /v2/users" => {
				let mut user = machine_user("10", "zapp/a.example");
				user["state"] = json!(state);
				ok(json!({"result": [user]}))
			}
			"POST /management/v1/users/10/metadata/_search" => {
				metadata(&[("origin", "https://a.example"), ("creator.1", "1"), ("creator.2", "1")])
			}
			"POST /management/v1/users/10/pats/_search" => ok(json!({"result": pats})),
			"GET /management/v1/projects/1" | "DELETE /management/v1/projects/1" => {
				status(StatusCode::NOT_FOUND)
			}
			"GET /management/v1/projects/2" => {
				ok(json!({"project": {"id": "2", "state": "PROJECT_STATE_ACTIVE"}}))
			}
			"POST /management/v1/users/10/keys/_search"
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

	const ACTIVE: &str = "USER_STATE_ACTIVE";

	/// The calls that find out an account's age.
	const JUDGE: [&str; 4] = [
		"POST /v2/users",
		"POST /management/v1/users/10/metadata/_search",
		"POST /management/v1/users/10/pats/_search",
		"POST /management/v1/users/10/keys/_search",
	];

	const DEACTIVATE: [&str; 5] = [
		"POST /management/v1/users/10/metadata/_search",
		"POST /v2/users/10/deactivate",
		"GET /management/v1/projects/1",
		"GET /management/v1/projects/2",
		"POST /management/v1/projects/2/_deactivate",
	];

	#[tokio::test]
	async fn soft_collection_only_deactivates() {
		let calls = pass(ACTIVE, json!([]), 1, 1_000_000).await;
		assert_eq!(calls, [JUDGE.as_slice(), &DEACTIVATE].concat());
	}

	#[tokio::test]
	async fn hard_collection_first_deactivates_an_active_account() {
		let calls = pass(ACTIVE, json!([]), 1, 1).await;
		assert_eq!(calls, [JUDGE.as_slice(), &DEACTIVATE].concat());
	}

	#[tokio::test]
	async fn hard_collection_deletes_projects_then_the_account() {
		let deletes = [
			"POST /management/v1/users/10/metadata/_search",
			"DELETE /management/v1/projects/1",
			"DELETE /management/v1/projects/2",
			"DELETE /v2/users/10",
		];
		let calls = pass("USER_STATE_INACTIVE", json!([]), 1, 1).await;
		assert_eq!(calls, [JUDGE.as_slice(), &deletes].concat());
	}

	#[tokio::test]
	async fn recent_credential_protects_an_old_account() {
		let recent = json!([
			{"details": {"creationDate": "2000-01-01T00:00:00Z"}},
			{"details": {"creationDate": "2999-01-01T00:00:00.123456Z"}},
		]);
		assert_eq!(pass(ACTIVE, recent, 1, 1).await, JUDGE);
	}

	#[tokio::test]
	async fn unreadable_credential_dates_protect_an_account() {
		for details in [json!({}), json!({"creationDate": "yesterday"})] {
			let calls = pass("USER_STATE_INACTIVE", json!([{"details": details}]), 1, 1).await;
			assert!(JUDGE.starts_with(&calls.iter().map(String::as_str).collect::<Vec<_>>()));
		}
	}
}
