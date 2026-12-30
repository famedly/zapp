// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Garbage collection of zapp-managed service accounts and their projects:
//! see docs/how-it-works.md#garbage-collection.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use serde::Deserialize;
use time::OffsetDateTime;
use tracing::{info, warn};

use crate::domain::{
	duration,
	ports::UserState,
	provisioning::{ManagedAccount, Provisioner, creator_project_ids},
};

/// Garbage collection thresholds. An account's age is the time since its
/// newest personal access token or machine key was created (or since the
/// account was created, if it has none).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcConfig {
	/// How often to run a collection pass, e.g. "10m".
	#[serde(default = "default_gc_interval", deserialize_with = "duration::deserialize")]
	pub interval: Duration,
	/// Age after which a service account and its projects are deactivated,
	/// e.g. "24h". A renewal reactivates them.
	#[serde(deserialize_with = "duration::deserialize")]
	pub soft: Duration,
	/// Age after which a service account's projects and then the account
	/// itself are deleted, e.g. "36h". Must not be shorter than `soft`.
	#[serde(deserialize_with = "duration::deserialize")]
	pub hard: Duration,
}

fn default_gc_interval() -> Duration {
	Duration::from_secs(10 * 60)
}

/// Which stage garbage collection reached for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
	/// Younger than the soft threshold: nothing to do.
	Fresh,
	/// Older than the soft threshold: deactivate.
	Soft,
	/// Older than the hard threshold: delete, once an earlier pass has
	/// deactivated it.
	Hard,
}

/// Picks the stage for an account whose last activity was at `last_active`.
fn stage(config: &GcConfig, now: OffsetDateTime, last_active: OffsetDateTime) -> Stage {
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
pub async fn run(config: GcConfig, org_ids: BTreeSet<String>, provisioner: Arc<Provisioner>) {
	// Not at once: after a downtime of zapp, clients get to renew first.
	let start = tokio::time::Instant::now() + config.interval;
	let mut ticker = tokio::time::interval_at(start, config.interval);
	ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
	loop {
		ticker.tick().await;
		for org_id in &org_ids {
			if let Err(e) = collect(&config, &provisioner, org_id).await {
				warn!("garbage collection in org {org_id} failed: {e:#}");
			}
		}
	}
}

/// One garbage collection pass over organisation `org_id`. Failures on a
/// single account are logged and do not stop the pass.
pub async fn collect(
	config: &GcConfig,
	provisioner: &Provisioner,
	org_id: &str,
) -> anyhow::Result<()> {
	let now = OffsetDateTime::now_utc();
	for account in provisioner.managed_accounts(org_id).await? {
		if let Err(e) = collect_account(config, provisioner, org_id, &account, now).await {
			warn!(
				"garbage collecting service account {} ({}) failed: {e:#}",
				account.user.username, account.user.id
			);
		}
	}
	Ok(())
}

async fn collect_account(
	config: &GcConfig,
	provisioner: &Provisioner,
	org_id: &str,
	ManagedAccount { user, origin, .. }: &ManagedAccount,
	now: OffsetDateTime,
) -> anyhow::Result<()> {
	// No renewal may revive the account between age check and deletes.
	let _exclusive = provisioner.gc_lock.write().await;
	let zitadel = &provisioner.zitadel;
	let last_credential = zitadel.last_credential_issued(org_id, &user.id).await?;
	let Some(last_active) = last_credential.max(user.created_at) else {
		// Zitadel always reports creation dates; without one there is no
		// safe way to judge age.
		warn!("service account {} ({}) has no creation date; skipping", user.username, user.id);
		return Ok(());
	};

	let stage = stage(config, now, last_active);
	if stage == Stage::Fresh {
		return Ok(());
	}
	let who = format!(
		"service account {} ({}) for issuer {origin}, last active {last_active}",
		user.username, user.id
	);
	// Read under the lock: a renewal may have recorded another one meanwhile.
	let project_ids = creator_project_ids(&zitadel.user_metadata(org_id, &user.id).await?);
	let active = user.state == UserState::Active;

	if stage == Stage::Hard && !active {
		for project_id in &project_ids {
			zitadel.delete_project(org_id, project_id).await?;
			info!("deleted project {project_id} of {who}");
		}
		zitadel.delete_user(&user.id).await?;
		info!("deleted {who}");
		return Ok(());
	}

	// Deactivate the account first: it is the thing holding credentials.
	if active {
		zitadel.deactivate_user(&user.id).await?;
		info!("deactivated {who}");
	}
	for project_id in &project_ids {
		if zitadel.is_project_active(org_id, project_id).await? {
			zitadel.deactivate_project(org_id, project_id).await?;
			info!("deactivated project {project_id} of {who}");
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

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
}
