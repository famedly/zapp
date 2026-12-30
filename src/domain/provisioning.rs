// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Service accounts and the projects they own, and whom they belong to: see
//! docs/how-it-works.md#provisioning.

use std::{collections::BTreeMap, time::Duration};

use anyhow::Context as _;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::domain::ports::{Credential, CredentialType, User, UserState, Zitadel};

/// The name zapp derives for an issuer is held by an account or project it
/// must not take over; only an operator can resolve that.
#[derive(Debug, thiserror::Error)]
#[error("{0}; refusing to take it over")]
pub struct NameTaken(String);

/// Metadata key on a zapp-managed service account holding the issuer URL it
/// was provisioned for. Its presence marks the account as zapp-managed.
const METADATA_ORIGIN: &str = "origin";

/// Metadata key prefix `creator.<project id>` (value `1`) recording that the
/// service account was provisioned as creator of that project.
const METADATA_CREATOR_PREFIX: &str = "creator.";

/// What zapp provisioned for an issuer.
#[derive(Debug)]
pub struct Provisioned {
	pub issuer: String,
	/// Username of the service account, e.g. "zapp/app.famedly.dev/k8s".
	pub username: String,
	pub user_id: String,
	/// ID of the project (of the same name) the service account owns.
	pub project_id: String,
	pub credential: Credential,
	/// Expiry of the credential, RFC 3339.
	pub expires_at: String,
}

/// A zapp-managed service account.
pub struct ManagedAccount {
	pub user: User,
	/// Issuer the account was provisioned for (`origin` metadata).
	pub origin: String,
	/// `creator.*` metadata, written only by zapp.
	project_ids: Vec<String>,
}

/// Project IDs recorded in `creator.<id>` metadata keys. Only numeric IDs
/// are accepted, since they end up in request paths.
pub fn creator_project_ids(metadata: &BTreeMap<String, String>) -> Vec<String> {
	metadata
		.keys()
		.filter_map(|key| key.strip_prefix(METADATA_CREATOR_PREFIX))
		.filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
		.map(str::to_string)
		.collect()
}

/// Provisions service accounts and the projects they own.
pub struct Provisioner {
	pub(super) zitadel: Box<dyn Zitadel>,
	/// Shared by provisioning, exclusive for GC on one account, so GC never
	/// acts on an account a renewal is bringing back.
	/// shortcut: per process, a rolling update briefly runs two; use a lease
	/// in Zitadel or Kubernetes if zapp ever runs more than one replica.
	pub(super) gc_lock: RwLock<()>,
}

impl Provisioner {
	pub fn new(zitadel: Box<dyn Zitadel>) -> Self {
		Self { zitadel, gc_lock: RwLock::new(()) }
	}

	/// Waits for the account that is being made or collected, whose client may
	/// be gone: stopped halfway, it would lack its mark.
	pub async fn finish(&self) {
		drop(self.gc_lock.write().await);
	}

	/// Ensures that in organisation `org_id` an active service account `name`
	/// and an active project `name` exist, that the service account records
	/// itself as creator of the project (metadata), owns it and holds exactly
	/// `instance_roles` on the instance (if any), and issues a credential of
	/// the requested kind valid for `duration`.
	///
	/// Both are created optimistically. On a name conflict the existing one is
	/// adopted only if its metadata ties it to `issuer` or to nobody, so
	/// renewals and concurrent requests converge on the same pair. An adopted
	/// service account keeps its earlier credentials until they expire; any
	/// other project it recorded itself as creator of is removed, so an
	/// account owns exactly one project.
	pub async fn provision(
		&self,
		org_id: &str,
		name: &str,
		issuer: &str,
		duration: Duration,
		instance_roles: &[String],
		credential_type: CredentialType,
	) -> anyhow::Result<Provisioned> {
		let _provisioning = self.gc_lock.read().await;
		let (user_id, metadata) = self.ensure_service_account(org_id, name, issuer).await?;
		let project_id = self.ensure_project(org_id, name, &user_id, &metadata).await?;
		self.release_stale_projects(org_id, &user_id, &metadata, &project_id).await?;
		self.zitadel.set_project_owner(org_id, &project_id, &user_id).await?;
		// shortcut: roles removed from a grant stay on existing accounts, since
		// revoking them needs IAM_OWNER; revoke here if every zapp ever has it.
		if !instance_roles.is_empty() {
			self.zitadel.set_instance_roles(&user_id, instance_roles).await?;
		}

		let expires_at = (OffsetDateTime::now_utc() + duration)
			.format(&Rfc3339)
			.context("formatting credential expiry")?;
		let credential =
			self.zitadel.create_credential(org_id, &user_id, credential_type, &expires_at).await?;
		// The credential is issued; leftovers are removed on the next renewal.
		if let Err(e) = self.zitadel.delete_expired_credentials(org_id, &user_id).await {
			warn!("removing expired credentials of service account {user_id} failed: {e:#}");
		}

		Ok(Provisioned {
			issuer: issuer.to_string(),
			username: name.to_string(),
			user_id,
			project_id,
			credential,
			expires_at,
		})
	}

	/// Creates service account `name` stamped with `origin` = `issuer`, or
	/// adopts the existing one unless it belongs to another issuer, and
	/// reactivates it. Returns its id and metadata.
	async fn ensure_service_account(
		&self,
		org_id: &str,
		name: &str,
		issuer: &str,
	) -> anyhow::Result<(String, BTreeMap<String, String>)> {
		let origin = BTreeMap::from([(METADATA_ORIGIN.to_string(), issuer.to_string())]);
		let description = format!("zapp-managed service account for issuer {issuer}");
		if let Some(user_id) =
			self.zitadel.create_service_account(org_id, name, &description).await?
		{
			if let Err(e) =
				self.zitadel.set_user_metadata(org_id, &user_id, METADATA_ORIGIN, issuer).await
			{
				// Without origin GC would never find it.
				if let Err(cleanup) = self.zitadel.delete_user(&user_id).await {
					warn!("{cleanup:#}");
				}
				return Err(e);
			}
			return Ok((user_id, origin));
		}

		// Also when the holder is in an organisation zapp may not read.
		let user = self.zitadel.find_user(org_id, name).await?.with_context(|| {
			format!("service account {name} exists according to Zitadel but cannot be found")
		})?;
		if !user.is_machine {
			return Err(
				NameTaken(format!("user {name} exists but is not a service account")).into()
			);
		}
		let user_id = user.id;
		if user.org_id.as_deref() != Some(org_id) {
			return Err(NameTaken(format!(
				"service account {name} ({user_id}) exists in another organisation, {}",
				user.org_id.as_deref().unwrap_or("unknown")
			))
			.into());
		}

		let mut metadata = self.zitadel.user_metadata(org_id, &user_id).await?;
		match metadata.get(METADATA_ORIGIN) {
			Some(owner) if owner == issuer => {}
			Some(owner) => {
				return Err(NameTaken(format!(
					"service account {name} ({user_id}) belongs to issuer {owner}"
				))
				.into());
			}
			// zapp's own create that failed before stamping origin.
			None if user.username == name => {
				self.zitadel.set_user_metadata(org_id, &user_id, METADATA_ORIGIN, issuer).await?;
				metadata.extend(origin);
			}
			None => {
				return Err(NameTaken(format!(
					"service account {name} ({user_id}) exists in other letter case and is not zapp's"
				))
				.into());
			}
		}
		match user.state {
			UserState::Inactive => {
				self.zitadel.reactivate_user(&user_id).await?;
				info!("reactivated service account {name} ({user_id})");
			}
			UserState::Locked => {
				self.zitadel.unlock_user(&user_id).await?;
				info!("unlocked service account {name} ({user_id})");
			}
			UserState::Active | UserState::Other => {}
		}
		Ok((user_id, metadata))
	}

	/// Creates project `name` and records `user_id` as its creator, or adopts
	/// the existing one unless another managed account records it, and
	/// reactivates it.
	async fn ensure_project(
		&self,
		org_id: &str,
		name: &str,
		user_id: &str,
		metadata: &BTreeMap<String, String>,
	) -> anyhow::Result<String> {
		if let Some(project_id) = self.zitadel.create_project(org_id, name).await? {
			if let Err(e) = self.record_creator(org_id, user_id, &project_id).await {
				// Unrecorded, no account would own or collect it.
				if let Err(cleanup) = self.zitadel.delete_project(org_id, &project_id).await {
					warn!("{cleanup:#}");
				}
				return Err(e);
			}
			return Ok(project_id);
		}

		let project = self.zitadel.find_project(org_id, name).await?.with_context(|| {
			format!("project {name} exists according to Zitadel but cannot be found")
		})?;
		let project_id = project.id;
		if !creator_project_ids(metadata).contains(&project_id) {
			let accounts = self.managed_accounts(org_id).await?;
			if let Some(owner) = accounts.iter().find(|account| {
				account.user.id != user_id && account.project_ids.contains(&project_id)
			}) {
				return Err(NameTaken(format!(
					"project {name} ({project_id}) belongs to service account {} of issuer {}",
					owner.user.id, owner.origin
				))
				.into());
			}
			if project.name != name {
				return Err(NameTaken(format!(
					"project {name} ({project_id}) exists in other letter case and is not zapp's"
				))
				.into());
			}
			// Unrecorded: zapp's own create that failed before recording it.
			self.record_creator(org_id, user_id, &project_id).await?;
		}
		if !project.active {
			self.zitadel.reactivate_project(org_id, &project_id).await?;
			info!("reactivated project {name} ({project_id})");
		}
		Ok(project_id)
	}

	async fn record_creator(
		&self,
		org_id: &str,
		user_id: &str,
		project_id: &str,
	) -> anyhow::Result<()> {
		let key = format!("{METADATA_CREATOR_PREFIX}{project_id}");
		self.zitadel.set_user_metadata(org_id, user_id, &key, "1").await
	}

	/// Removes every project the account's `metadata` records it as creator
	/// of except `keep`, and forgets them in its metadata.
	///
	/// Not gated on `PROJECT_OWNER`: the account can drop its own membership
	/// (docs/how-it-works.md#trust-model).
	async fn release_stale_projects(
		&self,
		org_id: &str,
		user_id: &str,
		metadata: &BTreeMap<String, String>,
		keep: &str,
	) -> anyhow::Result<()> {
		let stale: Vec<String> =
			creator_project_ids(metadata).into_iter().filter(|id| id != keep).collect();
		if stale.is_empty() {
			return Ok(());
		}
		for project_id in &stale {
			self.zitadel.delete_project(org_id, project_id).await?;
			info!("removed stale project {project_id} of service account {user_id}");
		}
		let keys: Vec<String> =
			stale.iter().map(|id| format!("{METADATA_CREATOR_PREFIX}{id}")).collect();
		self.zitadel.delete_user_metadata(org_id, user_id, &keys).await
	}

	/// The zapp-managed service accounts (those with `origin` metadata) of
	/// organisation `org_id`, including deactivated ones. Never filters by
	/// name: an account can rename itself.
	pub async fn managed_accounts(&self, org_id: &str) -> anyhow::Result<Vec<ManagedAccount>> {
		let mut accounts = Vec::new();
		for user in self.zitadel.list_service_accounts(org_id).await? {
			let mut metadata = self.zitadel.user_metadata(org_id, &user.id).await?;
			let Some(origin) = metadata.remove(METADATA_ORIGIN) else { continue };
			accounts.push(ManagedAccount {
				user,
				origin,
				project_ids: creator_project_ids(&metadata),
			});
		}
		Ok(accounts)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn creator_ids_are_numeric_only() {
		let metadata: BTreeMap<String, String> = [
			("origin", "https://a.example"),
			("creator.123", "1"),
			("creator.", "1"),
			("creator.../users/1", "1"),
			("creator.42x", "1"),
			("creator.7", "1"),
		]
		.into_iter()
		.map(|(k, v)| (k.to_string(), v.to_string()))
		.collect();
		assert_eq!(creator_project_ids(&metadata), vec!["123", "7"]);
	}
}
