// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{collections::BTreeMap, time::Duration};

use anyhow::Context as _;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use famedly_zitadel_rust_client::v2::{
	HEADER_ZITADEL_ORGANIZATION_ID, Zitadel,
	authentication::Token,
	management::{
		V1GetProjectByIdResponse, V1Project, V1ProjectNameQuery, V1ProjectQuery, V1ProjectState,
		V1TextQueryMethod,
	},
	users::{
		Details, OrganizationIdQuery, SearchQuery, TextQueryMethod, TypeQuery, User, UserNameQuery,
		UserState, Userv2Type,
	},
};
use futures::TryStreamExt as _;
use reqwest::{Method, StatusCode};
use reqwest_middleware::ClientWithMiddleware;
use serde::{
	Deserialize, Serialize,
	de::{DeserializeOwned, IgnoredAny},
};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{RwLock, RwLockWriteGuard};
use tracing::{info, warn};
use url::Url;

use crate::config::ZitadelConfig;

/// The name zapp derives for an issuer is held by an account or project it
/// must not take over; only an operator can resolve that.
#[derive(Debug, thiserror::Error)]
#[error("{0}; refusing to take it over")]
pub struct NameTaken(String);

/// Administrator role of a user on a project.
const PROJECT_OWNER: &str = "PROJECT_OWNER";

/// Metadata key on a zapp-managed service account holding the issuer URL it
/// was provisioned for. Its presence marks the account as zapp-managed.
pub const METADATA_ORIGIN: &str = "origin";

/// Metadata key prefix `creator.<project id>` (value `1`) recording that the
/// service account was provisioned as creator of that project.
pub const METADATA_CREATOR_PREFIX: &str = "creator.";

/// Page size for management API list calls.
const PAGE_SIZE: usize = 100;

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

/// What zapp provisioned for an issuer.
#[derive(Debug)]
pub struct Provisioned {
	/// Username of the service account, e.g. "zapp/app.famedly.dev/k8s".
	pub username: String,
	pub user_id: String,
	/// ID of the project (of the same name) the service account owns.
	pub project_id: String,
	pub credential: Credential,
	/// Expiry of the credential, RFC 3339.
	pub expires_at: String,
}

/// A zapp-managed service account, as seen by garbage collection.
#[derive(Debug)]
pub struct ManagedAccount {
	pub user_id: String,
	pub username: String,
	/// Whether the account is active (as opposed to deactivated/locked).
	pub active: bool,
	pub created_at: Option<OffsetDateTime>,
	/// Issuer the account was provisioned for (`origin` metadata).
	pub origin: String,
	/// `creator.*` metadata, written only by zapp.
	pub project_ids: Vec<String>,
}

/// A non-success answer from Zitadel, kept typed so callers can react to
/// specific statuses (409: name already taken, 404: gone).
#[derive(Debug, thiserror::Error)]
#[error("Zitadel answered {status}: {body}")]
pub struct HttpError {
	pub status: StatusCode,
	pub body: String,
}

fn has_status(err: &anyhow::Error, status: StatusCode) -> bool {
	err.downcast_ref::<HttpError>().is_some_and(|e| e.status == status)
}

/// Whether Zitadel refused a state change because of the current state, i.e.
/// a concurrent request made it already. Over REST that is a 400 with gRPC
/// code 9 (`FAILED_PRECONDITION`).
fn is_failed_precondition(err: &anyhow::Error) -> bool {
	err.downcast_ref::<HttpError>().is_some_and(|e| {
		serde_json::from_str::<serde_json::Value>(&e.body).is_ok_and(|body| body["code"] == 9)
	})
}

#[derive(Deserialize)]
struct IdResponse {
	id: String,
}

#[derive(Deserialize)]
struct UserIdResponse {
	#[serde(rename = "userId")]
	user_id: String,
}

#[derive(Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct Listing<T> {
	#[serde(default = "Vec::new")]
	result: Vec<T>,
}

#[derive(Deserialize)]
struct ObjectDetails {
	#[serde(rename = "creationDate")]
	creation_date: String,
}

#[derive(Deserialize)]
struct Dated {
	details: ObjectDetails,
}

#[derive(Deserialize)]
struct MetadataEntry {
	key: String,
	/// Base64-encoded.
	#[serde(default)]
	value: String,
}

#[derive(Deserialize)]
struct Expiring {
	id: String,
	#[serde(rename = "expirationDate")]
	expiration_date: Option<String>,
}

fn parse_time(rfc3339: &str) -> Option<OffsetDateTime> {
	OffsetDateTime::parse(rfc3339, &Rfc3339).ok()
}

/// Project IDs recorded in `creator.<id>` metadata keys. Only numeric IDs
/// are accepted, since they end up in request paths.
fn creator_project_ids(metadata: &BTreeMap<String, String>) -> Vec<String> {
	metadata
		.keys()
		.filter_map(|key| key.strip_prefix(METADATA_CREATOR_PREFIX))
		.filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
		.map(str::to_string)
		.collect()
}

fn is_owned_by(user: &User, org_id: &str) -> bool {
	user.details().and_then(Details::resource_owner).is_some_and(|owner| owner == org_id)
}

/// Zitadel client provisioning service accounts and the projects they own.
pub struct ZitadelClient {
	zitadel: Zitadel,
	/// Separate token holder for the requests made without the client
	/// library (which hides HTTP status codes zapp needs to react to); it
	/// authenticates with the same service user key.
	token: Token,
	http: ClientWithMiddleware,
	url: Url,
	/// Shared by provisioning, exclusive for GC on one account, so GC never
	/// acts on an account a renewal is bringing back.
	/// shortcut: per process, a rolling update briefly runs two; use a lease
	/// in Zitadel or Kubernetes if zapp ever runs more than one replica.
	gc_lock: RwLock<()>,
}

impl ZitadelClient {
	/// Connects to Zitadel, authenticating as the configured service user.
	/// Fails fast if the key file is unusable or Zitadel is unreachable.
	pub async fn new(config: &ZitadelConfig) -> anyhow::Result<Self> {
		let http = reqwest_middleware::ClientBuilder::new(
			reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
		)
		.build();
		let zitadel = Zitadel::new(http.clone(), config.url.clone(), config.key_file.clone(), None)
			.await
			.with_context(|| format!("authenticating against Zitadel at {}", config.url))?;
		let token = Token::new(config.url.clone(), &config.key_file, http.clone(), None, None)
			.await
			.with_context(|| format!("authenticating against Zitadel at {}", config.url))?;
		Ok(Self { zitadel, token, http, url: config.url.clone(), gc_lock: RwLock::new(()) })
	}

	/// Base URL of the Zitadel instance the credentials are valid for.
	pub fn url(&self) -> &Url {
		&self.url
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
		name: &str,
		issuer: &str,
		org_id: &str,
		duration: Duration,
		instance_roles: &[String],
		credential_type: CredentialType,
	) -> anyhow::Result<Provisioned> {
		let _provisioning = self.gc_lock.read().await;
		let (user_id, metadata) = self.ensure_service_account(name, issuer, org_id).await?;
		let project_id = self.ensure_project(name, org_id, &user_id, &metadata).await?;
		self.release_stale_projects(org_id, &user_id, &metadata, &project_id).await?;
		self.ensure_member(
			&format!("management/v1/projects/{project_id}/members"),
			Some(org_id),
			&user_id,
			&[PROJECT_OWNER],
		)
		.await
		.context("making service account project owner")?;
		// ponytail: a grant whose instance_roles were removed leaves existing
		// memberships in place until GC deletes the account. Revoking them
		// here would need IAM_OWNER for every zapp, even without such grants.
		if !instance_roles.is_empty() {
			self.ensure_member("admin/v1/members", None, &user_id, instance_roles)
				.await
				.context("making service account an instance member")?;
		}

		let expires_at = (OffsetDateTime::now_utc() + duration)
			.format(&Rfc3339)
			.context("formatting credential expiry")?;
		let credential = match credential_type {
			CredentialType::Pat => {
				Credential::Pat(self.create_pat(&user_id, org_id, &expires_at).await?)
			}
			CredentialType::Key => {
				Credential::Key(self.create_machine_key(&user_id, org_id, &expires_at).await?)
			}
		};
		// The credential is issued; leftovers are removed on the next renewal.
		if let Err(e) = self.remove_expired_credentials(&user_id, org_id).await {
			warn!("removing expired credentials of service account {user_id} failed: {e:#}");
		}

		Ok(Provisioned { username: name.to_string(), user_id, project_id, credential, expires_at })
	}

	/// Creates service account `name` stamped with `origin` = `issuer`, or
	/// adopts the existing one unless it belongs to another issuer, and
	/// reactivates it. Returns its id and metadata.
	async fn ensure_service_account(
		&self,
		name: &str,
		issuer: &str,
		org_id: &str,
	) -> anyhow::Result<(String, BTreeMap<String, String>)> {
		let origin = BTreeMap::from([(METADATA_ORIGIN.to_string(), issuer.to_string())]);
		let body = json!({
			"userName": name,
			"name": name,
			"description": format!("zapp-managed service account for issuer {issuer}"),
		});
		match self.call::<UserIdResponse>(Method::POST, "users/machine", org_id, Some(body)).await {
			Ok(created) => {
				let user_id = created.user_id;
				if let Err(e) =
					self.set_user_metadata(&user_id, org_id, METADATA_ORIGIN, issuer).await
				{
					// Without origin GC would never find it.
					if let Err(cleanup) = self.delete_user(&user_id).await {
						warn!("{cleanup:#}");
					}
					return Err(e);
				}
				return Ok((user_id, origin));
			}
			Err(e) if has_status(&e, StatusCode::CONFLICT) => {}
			Err(e) => return Err(e.context("creating service account")),
		}

		// Also when the holder is in an organisation zapp may not read.
		let user = self.find_user_named(name, org_id).await?.with_context(|| {
			format!("service account {name} exists according to Zitadel but cannot be found")
		})?;
		if user.machine().is_none() {
			return Err(
				NameTaken(format!("user {name} exists but is not a service account")).into()
			);
		}
		let user_id = user.user_id().cloned().context("Zitadel returned a user without id")?;
		if !is_owned_by(&user, org_id) {
			return Err(NameTaken(format!(
				"service account {name} ({user_id}) exists in another organisation, {}",
				user.details().and_then(Details::resource_owner).map_or("unknown", String::as_str)
			))
			.into());
		}

		let mut metadata = self.user_metadata(&user_id, org_id).await?;
		match metadata.get(METADATA_ORIGIN) {
			Some(owner) if owner == issuer => {}
			Some(owner) => {
				return Err(NameTaken(format!(
					"service account {name} ({user_id}) belongs to issuer {owner}"
				))
				.into());
			}
			// zapp's own create that failed before stamping origin.
			None if user.username().is_some_and(|username| username == name) => {
				self.set_user_metadata(&user_id, org_id, METADATA_ORIGIN, issuer).await?;
				metadata.extend(origin);
			}
			None => {
				return Err(NameTaken(format!(
					"service account {name} ({user_id}) exists in other letter case and is not zapp's"
				))
				.into());
			}
		}
		match user.state() {
			Some(UserState::Inactive) => {
				self.restore(&format!("v2/users/{user_id}/reactivate"), None)
					.await
					.context("reactivating service account")?;
				info!("reactivated service account {name} ({user_id})");
			}
			Some(UserState::Locked) => {
				self.restore(&format!("v2/users/{user_id}/unlock"), None)
					.await
					.context("unlocking service account")?;
				info!("unlocked service account {name} ({user_id})");
			}
			_ => {}
		}
		Ok((user_id, metadata))
	}

	/// Creates project `name` and records `user_id` as its creator, or adopts
	/// the existing one unless another managed account records it, and
	/// reactivates it.
	async fn ensure_project(
		&self,
		name: &str,
		org_id: &str,
		user_id: &str,
		metadata: &BTreeMap<String, String>,
	) -> anyhow::Result<String> {
		match self
			.call::<IdResponse>(Method::POST, "projects", org_id, Some(json!({ "name": name })))
			.await
		{
			Ok(created) => {
				if let Err(e) = self.record_creator(org_id, user_id, &created.id).await {
					// Unrecorded, no account would own or collect it.
					if let Err(cleanup) = self.remove_project(org_id, &created.id).await {
						warn!("{cleanup:#}");
					}
					return Err(e);
				}
				return Ok(created.id);
			}
			Err(e) if has_status(&e, StatusCode::CONFLICT) => {}
			Err(e) => return Err(e.context("creating project")),
		}

		let project = self.find_project_named(name, org_id).await?.with_context(|| {
			format!("project {name} exists according to Zitadel but cannot be found")
		})?;
		let project_id = project.id().cloned().context("Zitadel returned a project without id")?;
		if !creator_project_ids(metadata).contains(&project_id) {
			let accounts = self.list_managed_accounts(org_id).await?;
			if let Some(owner) = accounts.iter().find(|account| {
				account.user_id != user_id && account.project_ids.contains(&project_id)
			}) {
				return Err(NameTaken(format!(
					"project {name} ({project_id}) belongs to service account {} of issuer {}",
					owner.user_id, owner.origin
				))
				.into());
			}
			if project.name().is_none_or(|existing| existing != name) {
				return Err(NameTaken(format!(
					"project {name} ({project_id}) exists in other letter case and is not zapp's"
				))
				.into());
			}
			// Unrecorded: zapp's own create that failed before recording it.
			self.record_creator(org_id, user_id, &project_id).await?;
		}
		if !matches!(project.state(), Some(V1ProjectState::Active)) {
			self.restore(&format!("management/v1/projects/{project_id}/_reactivate"), Some(org_id))
				.await
				.context("reactivating project")?;
			info!("reactivated project {name} ({project_id})");
		}
		Ok(project_id)
	}

	/// Reactivates or unlocks what is at `path`; fine if a concurrent request
	/// already did.
	async fn restore(&self, path: &str, org_id: Option<&str>) -> anyhow::Result<()> {
		match self.request::<IgnoredAny>(Method::POST, path, org_id, Some(json!({}))).await {
			Err(e) if !is_failed_precondition(&e) => Err(e),
			_ => Ok(()),
		}
	}

	async fn record_creator(
		&self,
		org_id: &str,
		user_id: &str,
		project_id: &str,
	) -> anyhow::Result<()> {
		let key = format!("{METADATA_CREATOR_PREFIX}{project_id}");
		self.set_user_metadata(user_id, org_id, &key, "1").await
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
			self.remove_project(org_id, project_id).await?;
			info!("removed stale project {project_id} of service account {user_id}");
		}
		let keys: Vec<String> =
			stale.iter().map(|id| format!("{METADATA_CREATOR_PREFIX}{id}")).collect();
		self.delete_user_metadata(user_id, org_id, &keys).await
	}

	/// Gives `user_id` exactly `roles` in the member list at `members`,
	/// overwriting whatever roles it held there before.
	async fn ensure_member(
		&self,
		members: &str,
		org_id: Option<&str>,
		user_id: &str,
		roles: &[impl Serialize],
	) -> anyhow::Result<()> {
		let new = json!({ "userId": user_id, "roles": roles });
		match self.request::<IgnoredAny>(Method::POST, members, org_id, Some(new)).await {
			Err(e) if has_status(&e, StatusCode::CONFLICT) => {}
			created => return created.map(drop),
		}
		let path = format!("{members}/{user_id}");
		self.request::<IgnoredAny>(Method::PUT, &path, org_id, Some(json!({ "roles": roles })))
			.await
			.map(drop)
	}

	/// The project whose name Zitadel considers equal to `name`: it ignores
	/// letter case.
	async fn find_project_named(
		&self,
		name: &str,
		org_id: &str,
	) -> anyhow::Result<Option<V1Project>> {
		let query = V1ProjectQuery::new().with_name_query(
			V1ProjectNameQuery::new()
				.with_name(name.to_string())
				.with_method(V1TextQueryMethod::EqualsIgnoreCase),
		);
		let projects: Vec<V1Project> = self
			.zitadel
			.list_projects(Some(org_id.to_string()), None, Some(vec![query]))
			.context("searching existing projects")?
			.try_collect()
			.await
			.context("searching existing projects")?;
		// Never adopt anything we did not ask for.
		Ok(projects.into_iter().find(|project| {
			project.name().is_some_and(|existing| existing.eq_ignore_ascii_case(name))
		}))
	}

	/// The user holding `name`, which Zitadel compares without letter case and
	/// by default across all organisations; one in `org_id` comes first.
	async fn find_user_named(&self, name: &str, org_id: &str) -> anyhow::Result<Option<User>> {
		let queries = vec![SearchQuery::new().with_user_name_query(
			UserNameQuery::new(name.to_string()).with_method(TextQueryMethod::EqualsIgnoreCase),
		)];
		let users: Vec<User> = self
			.zitadel
			.list_users(Some(org_id.to_string()), None, None, Some(queries))
			.context("searching existing service accounts")?
			.try_collect()
			.await
			.context("searching existing service accounts")?;
		Ok(users
			.into_iter()
			.filter(|user| {
				user.username().is_some_and(|existing| existing.eq_ignore_ascii_case(name))
			})
			.max_by_key(|user| is_owned_by(user, org_id)))
	}

	/// Issues a personal access token for `user_id`, expiring at
	/// `expires_at` (RFC 3339).
	async fn create_pat(
		&self,
		user_id: &str,
		org_id: &str,
		expires_at: &str,
	) -> anyhow::Result<String> {
		#[derive(Deserialize)]
		struct Created {
			token: String,
		}
		let created: Created = self
			.call(
				Method::POST,
				&format!("users/{user_id}/pats"),
				org_id,
				Some(json!({ "expirationDate": expires_at })),
			)
			.await
			.context("creating personal access token")?;
		Ok(created.token)
	}

	/// Issues a machine key for `user_id`, expiring at `expires_at` (RFC
	/// 3339). Zitadel generates the keypair and returns the private key as
	/// its JSON key file.
	async fn create_machine_key(
		&self,
		user_id: &str,
		org_id: &str,
		expires_at: &str,
	) -> anyhow::Result<serde_json::Value> {
		#[derive(Deserialize)]
		struct Created {
			#[serde(rename = "keyDetails")]
			key_details: String,
		}
		let created: Created = self
			.call(
				Method::POST,
				&format!("users/{user_id}/keys"),
				org_id,
				Some(json!({ "type": "KEY_TYPE_JSON", "expirationDate": expires_at })),
			)
			.await
			.context("creating machine key")?;
		let key_file =
			BASE64_STANDARD.decode(created.key_details).context("decoding machine key")?;
		serde_json::from_slice(&key_file).context("decoding machine key")
	}

	/// Removes the personal access tokens and machine keys of `user_id`
	/// that have expired, since Zitadel keeps them forever.
	async fn remove_expired_credentials(&self, user_id: &str, org_id: &str) -> anyhow::Result<()> {
		let now = OffsetDateTime::now_utc();
		for kind in ["pats", "keys"] {
			let credentials: Vec<Expiring> =
				self.list_paged(&format!("users/{user_id}/{kind}/_search"), org_id).await?;
			for credential in credentials {
				if credential
					.expiration_date
					.as_deref()
					.and_then(parse_time)
					.is_some_and(|at| at < now)
				{
					self.delete(&format!("users/{user_id}/{kind}/{}", credential.id), org_id, None)
						.await
						.with_context(|| format!("removing expired {kind} {}", credential.id))?;
				}
			}
		}
		Ok(())
	}

	// --- Garbage collection primitives -----------------------------------

	/// Waits for running provisions to finish and holds new ones off while
	/// the guard lives.
	pub async fn lock_out_provisioning(&self) -> RwLockWriteGuard<'_, ()> {
		self.gc_lock.write().await
	}

	/// Lists the zapp-managed service accounts (machine users carrying
	/// `origin` metadata) of organisation `org_id`, including deactivated
	/// ones. Never filters by name: an account can rename itself.
	pub async fn list_managed_accounts(&self, org_id: &str) -> anyhow::Result<Vec<ManagedAccount>> {
		let queries = vec![
			SearchQuery::new().with_type_query(TypeQuery::new(Userv2Type::Machine)),
			SearchQuery::new()
				.with_organization_id_query(OrganizationIdQuery::new(org_id.to_string())),
		];
		let users: Vec<User> = self
			.zitadel
			.list_users(Some(org_id.to_string()), None, None, Some(queries))
			.context("listing service accounts")?
			.try_collect()
			.await
			.context("listing service accounts")?;

		let mut accounts = Vec::new();
		for user in users {
			let Some(user_id) = user.user_id() else { continue };
			if user.machine().is_none() {
				continue;
			}
			let metadata = self.user_metadata(user_id, org_id).await?;
			let Some(origin) = metadata.get(METADATA_ORIGIN) else { continue };
			accounts.push(ManagedAccount {
				user_id: user_id.clone(),
				username: user.username().cloned().unwrap_or_default(),
				active: matches!(user.state(), Some(UserState::Active)),
				created_at: user
					.details()
					.and_then(|details| details.creation_date())
					.and_then(|date| parse_time(date)),
				origin: origin.clone(),
				project_ids: creator_project_ids(&metadata),
			});
		}
		Ok(accounts)
	}

	/// The projects the account's `creator.*` metadata records now.
	pub async fn recorded_projects(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<Vec<String>> {
		Ok(creator_project_ids(&self.user_metadata(user_id, org_id).await?))
	}

	/// When the newest personal access token or machine key of `user_id`
	/// was created, if any.
	pub async fn last_credential_issued(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<Option<OffsetDateTime>> {
		let pats: Vec<Dated> = self
			.list_paged(&format!("users/{user_id}/pats/_search"), org_id)
			.await
			.context("listing personal access tokens")?;
		let keys: Vec<Dated> = self
			.list_paged(&format!("users/{user_id}/keys/_search"), org_id)
			.await
			.context("listing machine keys")?;
		// An unreadable date must not pass for "never issued": GC would delete.
		let issued: Vec<OffsetDateTime> = pats
			.iter()
			.chain(&keys)
			.map(|dated| OffsetDateTime::parse(&dated.details.creation_date, &Rfc3339))
			.collect::<Result<_, _>>()
			.context("parsing the creation date of a credential")?;
		Ok(issued.into_iter().max())
	}

	/// Whether project `project_id` is active; `None` if it no longer exists.
	pub async fn project_active(
		&self,
		org_id: &str,
		project_id: &str,
	) -> anyhow::Result<Option<bool>> {
		let project = match self
			.call::<V1GetProjectByIdResponse>(
				Method::GET,
				&format!("projects/{project_id}"),
				org_id,
				None,
			)
			.await
		{
			Ok(response) => response,
			Err(e) if has_status(&e, StatusCode::NOT_FOUND) => return Ok(None),
			Err(e) => return Err(e.context(format!("looking up project {project_id}"))),
		};
		Ok(Some(matches!(
			project.project().and_then(V1Project::state),
			Some(V1ProjectState::Active)
		)))
	}

	pub async fn deactivate_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()> {
		self.call::<IgnoredAny>(
			Method::POST,
			&format!("projects/{project_id}/_deactivate"),
			org_id,
			None,
		)
		.await
		.with_context(|| format!("deactivating project {project_id}"))?;
		Ok(())
	}

	pub async fn remove_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()> {
		self.delete(&format!("projects/{project_id}"), org_id, None)
			.await
			.with_context(|| format!("removing project {project_id}"))
	}

	pub async fn deactivate_user(&self, user_id: &str) -> anyhow::Result<()> {
		self.zitadel
			.deactivate_user(user_id)
			.await
			.with_context(|| format!("deactivating service account {user_id}"))?;
		Ok(())
	}

	pub async fn delete_user(&self, user_id: &str) -> anyhow::Result<()> {
		self.zitadel
			.delete_user(user_id)
			.await
			.with_context(|| format!("deleting service account {user_id}"))?;
		Ok(())
	}

	// --- Metadata ----------------------------------------------------------

	/// All metadata of the user, values decoded (non-UTF-8 values are
	/// skipped).
	async fn user_metadata(
		&self,
		user_id: &str,
		org_id: &str,
	) -> anyhow::Result<BTreeMap<String, String>> {
		let entries: Vec<MetadataEntry> = self
			.list_paged(&format!("users/{user_id}/metadata/_search"), org_id)
			.await
			.with_context(|| format!("listing metadata of service account {user_id}"))?;
		Ok(entries
			.into_iter()
			.filter_map(|entry| {
				let value = BASE64_STANDARD.decode(entry.value).ok()?;
				Some((entry.key, String::from_utf8(value).ok()?))
			})
			.collect())
	}

	async fn set_user_metadata(
		&self,
		user_id: &str,
		org_id: &str,
		key: &str,
		value: &str,
	) -> anyhow::Result<()> {
		self.zitadel
			.set_user_metadata(user_id, key, value, Some(org_id.to_string()))
			.await
			.with_context(|| format!("setting metadata of service account {user_id}"))?;
		Ok(())
	}

	async fn delete_user_metadata(
		&self,
		user_id: &str,
		org_id: &str,
		keys: &[String],
	) -> anyhow::Result<()> {
		let body = json!({ "keys": keys });
		self.delete(&format!("users/{user_id}/metadata/_bulk"), org_id, Some(body))
			.await
			.with_context(|| format!("deleting metadata of service account {user_id}"))
	}

	// --- Transport -----------------------------------------------------------

	/// Collects every page of a management API `_search` endpoint.
	async fn list_paged<T: DeserializeOwned>(
		&self,
		path: &str,
		org_id: &str,
	) -> anyhow::Result<Vec<T>> {
		let mut all = Vec::new();
		let mut offset = 0usize;
		loop {
			let page: Listing<T> = self
				.call(
					Method::POST,
					path,
					org_id,
					Some(json!({
						"query": { "offset": offset.to_string(), "limit": PAGE_SIZE, "asc": true },
					})),
				)
				.await?;
			let count = page.result.len();
			all.extend(page.result);
			if count < PAGE_SIZE {
				return Ok(all);
			}
			offset += count;
		}
	}

	/// Deletes what is at `path` of the management API; fine if it is gone, as
	/// after a concurrent request.
	async fn delete(
		&self,
		path: &str,
		org_id: &str,
		body: Option<serde_json::Value>,
	) -> anyhow::Result<()> {
		match self.call::<IgnoredAny>(Method::DELETE, path, org_id, body).await {
			Err(e) if !has_status(&e, StatusCode::NOT_FOUND) => Err(e),
			_ => Ok(()),
		}
	}

	/// Sends a management API v1 request to `path` (relative to
	/// `management/v1/`), acting in organisation `org_id`, and parses the
	/// response. Non-success answers surface as [`HttpError`].
	async fn call<T: DeserializeOwned>(
		&self,
		method: Method,
		path: &str,
		org_id: &str,
		body: Option<serde_json::Value>,
	) -> anyhow::Result<T> {
		self.request(method, &format!("management/v1/{path}"), Some(org_id), body).await
	}

	/// Sends a request to `path` (relative to the Zitadel base URL), acting
	/// in organisation `org_id` if given, and parses the response.
	/// Non-success answers surface as [`HttpError`].
	async fn request<T: DeserializeOwned>(
		&self,
		method: Method,
		path: &str,
		org_id: Option<&str>,
		body: Option<serde_json::Value>,
	) -> anyhow::Result<T> {
		let url = self.url.join(path)?;
		let mut request = self
			.http
			.request(method, url)
			.bearer_auth(self.token.token().await.context("refreshing Zitadel access token")?);
		if let Some(org_id) = org_id {
			request = request.header(HEADER_ZITADEL_ORGANIZATION_ID, org_id);
		}
		if let Some(body) = &body {
			request = request.json(body);
		}
		let response = request.send().await?;
		let status = response.status();
		let text = response.text().await?;
		if !status.is_success() {
			return Err(HttpError { status, body: text }.into());
		}
		let text = if text.trim().is_empty() { "null" } else { text.as_str() };
		serde_json::from_str(text).context("parsing Zitadel response")
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use std::sync::{Arc, Mutex};

	use aws_lc_rs::{
		encoding::{AsDer, Pkcs8V1Der},
		rsa::{KeyPair, KeySize},
	};
	use axum::{Json, Router, body::Bytes, http::Uri, routing::post};
	use serde_json::Value;

	use super::*;

	/// Every request the stub got but the token one: "METHOD /path" and body.
	pub(crate) type Calls = Arc<Mutex<Vec<(String, Value)>>>;

	/// A Zitadel answering `respond("METHOD /path", body)`, and a client
	/// authenticated against it.
	pub(crate) async fn stub(
		respond: impl Fn(&str, &Value) -> (StatusCode, Value) + Send + Sync + 'static,
	) -> (ZitadelClient, Calls) {
		let calls = Calls::default();
		let (recorded, respond) = (calls.clone(), Arc::new(respond));
		let token = json!({"access_token": "t", "token_type": "Bearer", "expires_in": 43199});
		let router = Router::new()
			.route("/oauth/v2/token", post(|| async { Json(token) }))
			.fallback(move |method: Method, uri: Uri, body: Bytes| {
				let (recorded, respond) = (recorded.clone(), respond.clone());
				async move {
					let call = format!("{method} {}", uri.path());
					let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let (status, answer) = respond(&call, &body);
					recorded.lock().unwrap().push((call, body));
					(status, Json(answer))
				}
			});
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

		let key: Pkcs8V1Der = KeyPair::generate(KeySize::Rsa2048).unwrap().as_der().unwrap();
		// The label apart, for the hook that looks for committed keys.
		let label = "PRIVATE KEY";
		let key = BASE64_STANDARD.encode(key.as_ref());
		let key = format!("-----BEGIN {label}-----\n{key}\n-----END {label}-----\n");
		let key_file = std::env::temp_dir().join(format!("zapp-stub-{}.json", addr.port()));
		let key = json!({"type": "serviceaccount", "keyId": "k", "userId": "u", "key": key});
		std::fs::write(&key_file, key.to_string()).unwrap();
		let config: ZitadelConfig =
			serde_json::from_value(json!({"url": format!("http://{addr}"), "key_file": key_file}))
				.unwrap();
		let client = ZitadelClient::new(&config).await;
		std::fs::remove_file(key_file).unwrap();
		(client.unwrap(), calls)
	}

	pub(crate) fn ok(body: Value) -> (StatusCode, Value) {
		(StatusCode::OK, body)
	}

	pub(crate) fn status(status: StatusCode) -> (StatusCode, Value) {
		(status, json!({}))
	}

	pub(crate) fn metadata(entries: &[(&str, &str)]) -> (StatusCode, Value) {
		let result: Vec<_> = entries
			.iter()
			.map(|(key, value)| json!({"key": key, "value": BASE64_STANDARD.encode(value)}))
			.collect();
		ok(json!({ "result": result }))
	}

	pub(crate) fn machine_user(id: &str, name: &str) -> Value {
		json!({
			"userId": id,
			"username": name,
			"state": "USER_STATE_ACTIVE",
			"machine": {},
			"details": {"creationDate": "2000-01-01T00:00:00Z", "resourceOwner": "1"},
		})
	}

	pub(crate) fn paths(calls: &Calls) -> Vec<String> {
		calls.lock().unwrap().iter().map(|(call, _)| call.clone()).collect()
	}

	const NAME: &str = "zapp/a.example";
	const ISSUER: &str = "https://a.example";

	async fn provision(zitadel: &ZitadelClient) -> anyhow::Result<Provisioned> {
		zitadel
			.provision(NAME, ISSUER, "1", Duration::from_secs(3600), &[], CredentialType::Pat)
			.await
	}

	#[tokio::test]
	async fn renewal_keeps_its_project_and_removes_the_stale_one() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine"
			| "POST /management/v1/projects"
			| "POST /management/v1/projects/2/members" => status(StatusCode::CONFLICT),
			"POST /v2/users" => ok(json!({"result": [machine_user("10", NAME)]})),
			"POST /management/v1/users/10/metadata/_search" => {
				metadata(&[("origin", ISSUER), ("creator.1", "1"), ("creator.2", "1")])
			}
			"POST /management/v1/projects/_search" => {
				ok(json!({"result": [{"id": "2", "name": NAME, "state": "PROJECT_STATE_ACTIVE"}]}))
			}
			"POST /management/v1/users/10/pats" => ok(json!({"token": "secret"})),
			"POST /management/v1/users/10/pats/_search" => ok(json!({"result": [
				{"id": "old", "expirationDate": "2000-01-01T00:00:00Z"},
				{"id": "new", "expirationDate": "2999-01-01T00:00:00Z"},
			]})),
			"POST /management/v1/users/10/keys/_search"
			| "DELETE /management/v1/projects/1"
			| "DELETE /management/v1/users/10/metadata/_bulk"
			| "PUT /management/v1/projects/2/members/10"
			| "DELETE /management/v1/users/10/pats/old" => ok(json!({})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		let provisioned = provision(&zitadel).await.unwrap();
		assert_eq!((provisioned.user_id.as_str(), provisioned.project_id.as_str()), ("10", "2"));
		assert_eq!(
			paths(&calls),
			[
				"POST /management/v1/users/machine",
				"POST /v2/users",
				"POST /management/v1/users/10/metadata/_search",
				"POST /management/v1/projects",
				"POST /management/v1/projects/_search",
				"DELETE /management/v1/projects/1",
				"DELETE /management/v1/users/10/metadata/_bulk",
				"POST /management/v1/projects/2/members",
				"PUT /management/v1/projects/2/members/10",
				"POST /management/v1/users/10/pats",
				"POST /management/v1/users/10/pats/_search",
				"DELETE /management/v1/users/10/pats/old",
				"POST /management/v1/users/10/keys/_search",
			]
		);
	}

	#[tokio::test]
	async fn human_user_is_refused() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine" => status(StatusCode::CONFLICT),
			"POST /v2/users" => ok(json!({"result": [
				{"userId": "10", "username": NAME, "state": "USER_STATE_ACTIVE", "human": {}},
			]})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		let error = provision(&zitadel).await.unwrap_err();
		assert!(error.to_string().contains("not a service account"), "{error:#}");
		assert!(error.is::<NameTaken>(), "{error:#}");
		assert_eq!(paths(&calls), ["POST /management/v1/users/machine", "POST /v2/users"]);
	}

	#[tokio::test]
	async fn account_of_another_issuer_is_refused() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine" => status(StatusCode::CONFLICT),
			"POST /v2/users" => ok(json!({"result": [machine_user("10", NAME)]})),
			"POST /management/v1/users/10/metadata/_search" => {
				metadata(&[("origin", "https://b.example"), ("creator.1", "1")])
			}
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		let error = provision(&zitadel).await.unwrap_err();
		assert!(error.to_string().contains("belongs to issuer https://b.example"), "{error:#}");
		assert!(error.is::<NameTaken>(), "{error:#}");
		assert_eq!(
			paths(&calls),
			[
				"POST /management/v1/users/machine",
				"POST /v2/users",
				"POST /management/v1/users/10/metadata/_search",
			]
		);
	}

	/// A new account `10` whose project name is taken by project 5; account
	/// `20` of another issuer records `other_creator`.
	async fn project_taken(other_creator: &'static str) -> (ZitadelClient, Calls) {
		stub(move |call, _| match call {
			"POST /management/v1/users/machine" => ok(json!({"userId": "10"})),
			"POST /management/v1/projects" => status(StatusCode::CONFLICT),
			"POST /management/v1/projects/_search" => {
				ok(json!({"result": [{"id": "5", "name": NAME, "state": "PROJECT_STATE_ACTIVE"}]}))
			}
			"POST /v2/users" => ok(json!({"result": [
				machine_user("10", NAME),
				machine_user("20", "zapp/b.example"),
			]})),
			"POST /management/v1/users/10/metadata/_search" => metadata(&[("origin", ISSUER)]),
			"POST /management/v1/users/20/metadata/_search" => {
				metadata(&[("origin", "https://b.example"), (other_creator, "1")])
			}
			"POST /management/v1/users/10/pats" => ok(json!({"token": "secret"})),
			"POST /management/v1/users/10/metadata/origin"
			| "POST /management/v1/users/10/metadata/creator.5"
			| "POST /management/v1/projects/5/members"
			| "POST /management/v1/users/10/pats/_search"
			| "POST /management/v1/users/10/keys/_search" => ok(json!({})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await
	}

	#[tokio::test]
	async fn project_recorded_by_another_account_is_refused() {
		let (zitadel, calls) = project_taken("creator.5").await;

		let error = provision(&zitadel).await.unwrap_err();
		assert!(error.to_string().contains("belongs to service account 20"), "{error:#}");
		assert!(error.is::<NameTaken>(), "{error:#}");
		assert_eq!(
			paths(&calls),
			[
				"POST /management/v1/users/machine",
				"POST /management/v1/users/10/metadata/origin",
				"POST /management/v1/projects",
				"POST /management/v1/projects/_search",
				"POST /v2/users",
				"POST /management/v1/users/10/metadata/_search",
				"POST /management/v1/users/20/metadata/_search",
			]
		);
	}

	#[tokio::test]
	async fn unrecorded_project_is_adopted_and_recorded() {
		let (zitadel, calls) = project_taken("creator.6").await;

		assert_eq!(provision(&zitadel).await.unwrap().project_id, "5");
		let calls = paths(&calls);
		for call in [
			"POST /management/v1/users/10/metadata/origin",
			"POST /management/v1/users/10/metadata/creator.5",
			"POST /management/v1/users/10/pats",
		] {
			assert!(calls.iter().any(|made| made == call), "{call} missing in {calls:?}");
		}
	}

	#[tokio::test]
	async fn failed_origin_write_deletes_the_new_account() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine" => ok(json!({"userId": "10"})),
			"POST /management/v1/users/10/metadata/origin" => status(StatusCode::FORBIDDEN),
			"DELETE /v2/users/10" => ok(json!({})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		provision(&zitadel).await.unwrap_err();
		assert_eq!(
			paths(&calls),
			[
				"POST /management/v1/users/machine",
				"POST /management/v1/users/10/metadata/origin",
				"DELETE /v2/users/10",
			]
		);
	}

	#[tokio::test]
	async fn failed_creator_write_deletes_the_new_project() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine" => ok(json!({"userId": "10"})),
			"POST /management/v1/projects" => ok(json!({"id": "5"})),
			"POST /management/v1/users/10/metadata/origin" | "DELETE /management/v1/projects/5" => {
				ok(json!({}))
			}
			_ => status(StatusCode::FORBIDDEN),
		})
		.await;

		provision(&zitadel).await.unwrap_err();
		assert_eq!(
			paths(&calls),
			[
				"POST /management/v1/users/machine",
				"POST /management/v1/users/10/metadata/origin",
				"POST /management/v1/projects",
				"POST /management/v1/users/10/metadata/creator.5",
				"DELETE /management/v1/projects/5",
			]
		);
	}

	/// A soft-collected account with a stale project, which a concurrent
	/// renewal restores and cleans up first.
	#[tokio::test]
	async fn renewal_restores_a_collected_account_alongside_another() {
		let (zitadel, calls) = stub(|call, _| match call {
			"POST /management/v1/users/machine"
			| "POST /management/v1/projects"
			| "POST /management/v1/projects/2/members"
			| "POST /admin/v1/members" => status(StatusCode::CONFLICT),
			"POST /v2/users" => {
				let mut user = machine_user("10", NAME);
				user["state"] = json!("USER_STATE_INACTIVE");
				ok(json!({"result": [user]}))
			}
			"POST /management/v1/users/10/metadata/_search" => {
				metadata(&[("origin", ISSUER), ("creator.1", "1"), ("creator.2", "1")])
			}
			"POST /management/v1/projects/_search" => ok(
				json!({"result": [{"id": "2", "name": NAME, "state": "PROJECT_STATE_INACTIVE"}]}),
			),
			"POST /v2/users/10/reactivate" | "POST /management/v1/projects/2/_reactivate" => {
				(StatusCode::BAD_REQUEST, json!({"code": 9, "message": "not inactive"}))
			}
			"DELETE /management/v1/projects/1"
			| "DELETE /management/v1/users/10/metadata/_bulk"
			| "DELETE /management/v1/users/10/pats/old" => status(StatusCode::NOT_FOUND),
			"POST /management/v1/users/10/pats/_search" => {
				ok(json!({"result": [{"id": "old", "expirationDate": "2000-01-01T00:00:00Z"}]}))
			}
			"POST /management/v1/users/10/keys" => {
				ok(json!({"keyDetails": BASE64_STANDARD.encode(r#"{"keyId": "k"}"#)}))
			}
			"PUT /management/v1/projects/2/members/10"
			| "PUT /admin/v1/members/10"
			| "POST /management/v1/users/10/keys/_search" => ok(json!({})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		let roles = ["IAM_OWNER_VIEWER".to_string()];
		let hour = Duration::from_secs(3600);
		let provisioned =
			zitadel.provision(NAME, ISSUER, "1", hour, &roles, CredentialType::Key).await.unwrap();
		assert!(matches!(provisioned.credential, Credential::Key(key) if key["keyId"] == "k"));
		let calls = calls.lock().unwrap();
		for call in [
			"POST /v2/users/10/reactivate",
			"POST /management/v1/projects/2/_reactivate",
			// Reached only past the token that is gone.
			"POST /management/v1/users/10/keys/_search",
		] {
			assert!(calls.iter().any(|(made, _)| made == call), "{call} missing");
		}
		let (_, body) = calls.iter().find(|(call, _)| call == "PUT /admin/v1/members/10").unwrap();
		assert_eq!(body["roles"], json!(roles));
	}

	#[tokio::test]
	async fn other_errors_on_reactivation_are_not_ignored() {
		let (zitadel, _) = stub(|_, _| (StatusCode::BAD_REQUEST, json!({"code": 3}))).await;
		assert!(zitadel.restore("v2/users/10/reactivate", None).await.is_err());
	}

	/// Zitadel compares names without letter case and across organisations.
	#[tokio::test]
	async fn unmarked_holder_in_other_case_or_organisation_is_refused() {
		for (username, organisation, reason) in
			[("ZAPP/a.example", "1", "other letter case"), (NAME, "2", "another organisation, 2")]
		{
			let (zitadel, _) = stub(move |call, _| match call {
				"POST /management/v1/users/machine" => status(StatusCode::CONFLICT),
				"POST /v2/users" => {
					let mut user = machine_user("10", username);
					user["details"]["resourceOwner"] = json!(organisation);
					ok(json!({"result": [user]}))
				}
				"POST /management/v1/users/10/metadata/_search" => ok(json!({})),
				_ => status(StatusCode::IM_A_TEAPOT),
			})
			.await;

			let error = provision(&zitadel).await.unwrap_err();
			assert!(error.to_string().contains(reason), "{error:#}");
			assert!(error.is::<NameTaken>(), "{error:#}");
		}
	}

	#[tokio::test]
	async fn project_in_other_case_is_refused() {
		let (zitadel, _) = stub(|call, _| match call {
			"POST /management/v1/users/machine" => ok(json!({"userId": "10"})),
			"POST /management/v1/users/10/metadata/origin" => ok(json!({})),
			"POST /management/v1/projects" => status(StatusCode::CONFLICT),
			"POST /management/v1/projects/_search" => {
				ok(json!({"result": [{"id": "5", "name": "ZAPP/a.example"}]}))
			}
			"POST /v2/users" => ok(json!({"result": []})),
			_ => status(StatusCode::IM_A_TEAPOT),
		})
		.await;

		let error = provision(&zitadel).await.unwrap_err();
		assert!(error.is::<NameTaken>(), "{error:#}");
	}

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
