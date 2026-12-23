// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What zapp needs from outside.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::domain::claims::{TokenClaims, VerifyError};

/// Asks an issuer whether a token is its own.
#[async_trait]
pub trait IssuerVerifier: Send + Sync {
	/// Verifies `token`, whose unverified claims the caller already parsed.
	async fn verify(&self, claims: &TokenClaims, token: &str) -> Result<(), VerifyError>;
}

/// Which kind of credential to issue for a service account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialType {
	/// A personal access token: an opaque bearer token, used as-is.
	#[default]
	Pat,
	/// A machine key: an RSA private key (Zitadel's JSON key file) with
	/// which the client signs JWTs to obtain short-lived access tokens.
	Key,
}

/// A credential issued for a service account.
#[derive(Debug)]
pub enum Credential {
	Pat(String),
	/// Zitadel's JSON key file.
	Key(serde_json::Value),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserState {
	Active,
	Inactive,
	Locked,
	Other,
}

#[derive(Debug)]
pub struct User {
	pub id: String,
	pub username: String,
	/// A service account, not a human.
	pub is_machine: bool,
	pub state: UserState,
	/// The organisation the user is in, if Zitadel tells.
	pub org_id: Option<String>,
	pub created_at: Option<OffsetDateTime>,
}

#[derive(Debug)]
pub struct Project {
	pub id: String,
	pub name: String,
	pub active: bool,
}

/// The Zitadel instance zapp provisions in. Names are compared without letter
/// case; deleting what is gone and restoring what is active succeed, since a
/// concurrent request may have come first.
#[async_trait]
pub trait Zitadel: Send + Sync {
	/// Creates a service account and returns its ID; `None` if the name is
	/// taken.
	async fn create_service_account(
		&self,
		org_id: &str,
		name: &str,
		description: &str,
	) -> anyhow::Result<Option<String>>;
	/// The user holding `name` in any organisation; one in `org_id` comes
	/// first.
	async fn find_user(&self, org_id: &str, name: &str) -> anyhow::Result<Option<User>>;
	/// All service accounts of the organisation, whatever their state.
	async fn list_service_accounts(&self, org_id: &str) -> anyhow::Result<Vec<User>>;
	async fn reactivate_user(&self, user_id: &str) -> anyhow::Result<()>;
	async fn unlock_user(&self, user_id: &str) -> anyhow::Result<()>;
	async fn deactivate_user(&self, user_id: &str) -> anyhow::Result<()>;
	async fn delete_user(&self, user_id: &str) -> anyhow::Result<()>;

	async fn user_metadata(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<BTreeMap<String, String>>;
	async fn set_user_metadata(
		&self,
		org_id: &str,
		user_id: &str,
		key: &str,
		value: &str,
	) -> anyhow::Result<()>;
	async fn delete_user_metadata(
		&self,
		org_id: &str,
		user_id: &str,
		keys: &[String],
	) -> anyhow::Result<()>;

	/// Creates a project and returns its ID; `None` if the name is taken.
	async fn create_project(&self, org_id: &str, name: &str) -> anyhow::Result<Option<String>>;
	async fn find_project(&self, org_id: &str, name: &str) -> anyhow::Result<Option<Project>>;
	/// `false` also if the project no longer exists.
	async fn is_project_active(&self, org_id: &str, project_id: &str) -> anyhow::Result<bool>;
	async fn reactivate_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()>;
	async fn deactivate_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()>;
	async fn delete_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()>;

	/// Makes the user `PROJECT_OWNER`, and nothing else, of the project.
	async fn set_project_owner(
		&self,
		org_id: &str,
		project_id: &str,
		user_id: &str,
	) -> anyhow::Result<()>;
	/// Gives the user exactly `roles` on the whole instance.
	async fn set_instance_roles(&self, user_id: &str, roles: &[String]) -> anyhow::Result<()>;

	/// Issues a credential expiring at `expires_at` (RFC 3339).
	async fn create_credential(
		&self,
		org_id: &str,
		user_id: &str,
		credential_type: CredentialType,
		expires_at: &str,
	) -> anyhow::Result<Credential>;
	/// Zitadel keeps expired credentials forever.
	async fn delete_expired_credentials(&self, org_id: &str, user_id: &str) -> anyhow::Result<()>;
	/// When the user's newest credential was created, if it has any. A date
	/// that cannot be read is an error: garbage collection would delete.
	async fn last_credential_issued(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<Option<OffsetDateTime>>;
}
