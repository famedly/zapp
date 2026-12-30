// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zitadel's API, as far as zapp needs it.

use std::{collections::BTreeMap, time::Duration};

use anyhow::Context as _;
use async_trait::async_trait;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Method, StatusCode};
use serde::{
	Deserialize, Serialize,
	de::{DeserializeOwned, IgnoredAny},
};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Mutex;
use url::Url;

use crate::{
	adapters::http_client,
	config::ZitadelConfig,
	domain::ports::{Credential, CredentialType, Project, User, UserState, Zitadel},
};

const ORGANIZATION_HEADER: &str = "x-zitadel-orgid";

/// Page size for list calls.
const PAGE_SIZE: usize = 100;

/// A non-success answer from Zitadel, kept typed so callers can react to
/// specific statuses (409: name already taken, 404: gone).
#[derive(Debug, thiserror::Error)]
#[error("Zitadel answered {status}: {body}")]
struct HttpError {
	status: StatusCode,
	body: String,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiUser {
	user_id: String,
	#[serde(default)]
	username: String,
	#[serde(default)]
	state: String,
	/// Only service accounts have it.
	machine: Option<IgnoredAny>,
	#[serde(default)]
	details: UserDetails,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserDetails {
	resource_owner: Option<String>,
	creation_date: Option<String>,
}

impl From<ApiUser> for User {
	fn from(user: ApiUser) -> Self {
		Self {
			id: user.user_id,
			username: user.username,
			is_machine: user.machine.is_some(),
			state: match user.state.as_str() {
				"USER_STATE_ACTIVE" => UserState::Active,
				"USER_STATE_INACTIVE" => UserState::Inactive,
				"USER_STATE_LOCKED" => UserState::Locked,
				_ => UserState::Other,
			},
			org_id: user.details.resource_owner,
			created_at: user.details.creation_date.as_deref().and_then(parse_time),
		}
	}
}

#[derive(Deserialize)]
struct ApiProject {
	id: String,
	#[serde(default)]
	name: String,
	#[serde(default)]
	state: String,
}

impl From<ApiProject> for Project {
	fn from(ApiProject { id, name, state }: ApiProject) -> Self {
		Self { id, name, active: state == "PROJECT_STATE_ACTIVE" }
	}
}

/// The key file Zitadel makes for a service user.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyFile {
	key_id: String,
	key: String,
	user_id: String,
}

struct AccessToken {
	token: String,
	renew_at: OffsetDateTime,
}

pub struct ZitadelClient {
	http: reqwest::Client,
	url: Url,
	key_id: String,
	key: EncodingKey,
	user_id: String,
	token: Mutex<Option<AccessToken>>,
}

impl ZitadelClient {
	/// Connects to Zitadel, authenticating as the configured service user.
	/// Fails fast if the key file is unusable or Zitadel is unreachable.
	pub async fn new(config: &ZitadelConfig) -> anyhow::Result<Self> {
		let path = config.key_file.display();
		let raw = std::fs::read(&config.key_file).with_context(|| format!("reading {path}"))?;
		let KeyFile { key_id, key, user_id } = serde_json::from_slice(&raw)
			.with_context(|| format!("{path} is not a service user's key file"))?;
		let client = Self {
			http: http_client().timeout(Duration::from_secs(30)).build()?,
			url: config.url.clone(),
			key_id,
			key: EncodingKey::from_rsa_pem(key.as_bytes())
				.with_context(|| format!("reading the private key in {path}"))?,
			user_id,
			token: Mutex::default(),
		};
		client
			.access_token()
			.await
			.with_context(|| format!("authenticating against Zitadel at {}", config.url))?;
		Ok(client)
	}

	/// The current access token, or a new one for a JWT signed with the service
	/// user's key (RFC 7523).
	async fn access_token(&self) -> anyhow::Result<String> {
		#[derive(Deserialize)]
		struct Issued {
			access_token: String,
			expires_in: u32,
		}

		// Held while asking, so concurrent requests ask once.
		let mut current = self.token.lock().await;
		let now = OffsetDateTime::now_utc();
		if let Some(AccessToken { token, renew_at }) = &*current
			&& now < *renew_at
		{
			return Ok(token.clone());
		}

		let mut header = Header::new(Algorithm::RS256);
		header.kid = Some(self.key_id.clone());
		let claims = json!({
			"iss": self.user_id,
			"sub": self.user_id,
			"aud": self.url.as_str().trim_end_matches('/'),
			"iat": now.unix_timestamp(),
			"exp": now.unix_timestamp() + 5 * 60,
		});
		let assertion = jsonwebtoken::encode(&header, &claims, &self.key)?;
		let issued: Issued = send(self.http.post(self.url.join("oauth/v2/token")?).form(&[
			("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
			("scope", "openid urn:zitadel:iam:org:project:id:zitadel:aud"),
			("assertion", &assertion),
		]))
		.await?;

		// A minute early, or halfway for a short-lived one, so that it never
		// expires on the way.
		let valid_for = Duration::from_secs(issued.expires_in.into());
		let renew_at = now + valid_for.saturating_sub(Duration::from_secs(60)).max(valid_for / 2);
		let token = issued.access_token;
		*current = Some(AccessToken { token: token.clone(), renew_at });
		Ok(token)
	}

	async fn list_users(
		&self,
		org_id: &str,
		queries: serde_json::Value,
	) -> anyhow::Result<Vec<User>> {
		let users: Vec<ApiUser> =
			self.list_paged("v2/users", org_id, queries).await.context("listing users")?;
		Ok(users.into_iter().map(User::from).collect())
	}

	/// Reactivates or unlocks what is at `path`; fine if a concurrent request
	/// already did.
	async fn restore(&self, path: &str, org_id: Option<&str>) -> anyhow::Result<()> {
		match self.request::<IgnoredAny>(Method::POST, path, org_id, Some(json!({}))).await {
			Err(e) if !is_failed_precondition(&e) => Err(e),
			_ => Ok(()),
		}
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

	/// Collects every page of what matches all `queries` at `path`.
	async fn list_paged<T: DeserializeOwned>(
		&self,
		path: &str,
		org_id: &str,
		queries: serde_json::Value,
	) -> anyhow::Result<Vec<T>> {
		let mut all = Vec::new();
		let mut offset = 0usize;
		loop {
			let page: Listing<T> = self
				.request(
					Method::POST,
					path,
					Some(org_id),
					Some(json!({
						"query": { "offset": offset.to_string(), "limit": PAGE_SIZE, "asc": true },
						"queries": &queries,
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
			.bearer_auth(self.access_token().await.context("refreshing Zitadel access token")?);
		if let Some(org_id) = org_id {
			request = request.header(ORGANIZATION_HEADER, org_id);
		}
		if let Some(body) = &body {
			request = request.json(body);
		}
		let answer = send(request).await;
		if answer.as_ref().is_err_and(|e| has_status(e, StatusCode::UNAUTHORIZED)) {
			// Refused before its time: the next request gets a new one.
			*self.token.lock().await = None;
		}
		answer
	}
}

/// Sends `request` and parses the response. Non-success answers surface as
/// [`HttpError`].
async fn send<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> anyhow::Result<T> {
	let response = request.send().await?;
	let status = response.status();
	let text = response.text().await?;
	if !status.is_success() {
		return Err(HttpError { status, body: text }.into());
	}
	let text = if text.trim().is_empty() { "null" } else { text.as_str() };
	serde_json::from_str(text).context("parsing Zitadel response")
}

#[async_trait]
impl Zitadel for ZitadelClient {
	async fn create_service_account(
		&self,
		org_id: &str,
		name: &str,
		description: &str,
	) -> anyhow::Result<Option<String>> {
		let body = json!({ "userName": name, "name": name, "description": description });
		match self.call::<UserIdResponse>(Method::POST, "users/machine", org_id, Some(body)).await {
			Ok(created) => Ok(Some(created.user_id)),
			Err(e) if has_status(&e, StatusCode::CONFLICT) => Ok(None),
			Err(e) => Err(e.context("creating service account")),
		}
	}

	async fn find_user(&self, org_id: &str, name: &str) -> anyhow::Result<Option<User>> {
		let query = json!({ "userName": name, "method": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE" });
		let users = self.list_users(org_id, json!([{ "userNameQuery": query }])).await?;
		// Never adopt anything we did not ask for.
		Ok(users
			.into_iter()
			.filter(|user| user.username.eq_ignore_ascii_case(name))
			.max_by_key(|user| user.org_id.as_deref() == Some(org_id)))
	}

	async fn list_service_accounts(&self, org_id: &str) -> anyhow::Result<Vec<User>> {
		let queries = json!([
			{ "typeQuery": { "type": "TYPE_MACHINE" } },
			{ "organizationIdQuery": { "organizationId": org_id } },
		]);
		let mut users = self.list_users(org_id, queries).await?;
		users.retain(|user| user.is_machine);
		Ok(users)
	}

	async fn reactivate_user(&self, user_id: &str) -> anyhow::Result<()> {
		self.restore(&format!("v2/users/{user_id}/reactivate"), None)
			.await
			.context("reactivating service account")
	}

	async fn unlock_user(&self, user_id: &str) -> anyhow::Result<()> {
		self.restore(&format!("v2/users/{user_id}/unlock"), None)
			.await
			.context("unlocking service account")
	}

	async fn deactivate_user(&self, user_id: &str) -> anyhow::Result<()> {
		let path = format!("v2/users/{user_id}/deactivate");
		self.request::<IgnoredAny>(Method::POST, &path, None, Some(json!({})))
			.await
			.with_context(|| format!("deactivating service account {user_id}"))?;
		Ok(())
	}

	async fn delete_user(&self, user_id: &str) -> anyhow::Result<()> {
		self.request::<IgnoredAny>(Method::DELETE, &format!("v2/users/{user_id}"), None, None)
			.await
			.with_context(|| format!("deleting service account {user_id}"))?;
		Ok(())
	}

	/// Values that are not UTF-8 are skipped.
	async fn user_metadata(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<BTreeMap<String, String>> {
		let entries: Vec<MetadataEntry> = self
			.list_paged(
				&format!("management/v1/users/{user_id}/metadata/_search"),
				org_id,
				json!([]),
			)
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
		org_id: &str,
		user_id: &str,
		key: &str,
		value: &str,
	) -> anyhow::Result<()> {
		let path = format!("users/{user_id}/metadata/{key}");
		let body = json!({ "value": BASE64_STANDARD.encode(value) });
		self.call::<IgnoredAny>(Method::POST, &path, org_id, Some(body))
			.await
			.with_context(|| format!("setting metadata of service account {user_id}"))?;
		Ok(())
	}

	async fn delete_user_metadata(
		&self,
		org_id: &str,
		user_id: &str,
		keys: &[String],
	) -> anyhow::Result<()> {
		let body = json!({ "keys": keys });
		self.delete(&format!("users/{user_id}/metadata/_bulk"), org_id, Some(body))
			.await
			.with_context(|| format!("deleting metadata of service account {user_id}"))
	}

	async fn create_project(&self, org_id: &str, name: &str) -> anyhow::Result<Option<String>> {
		let body = json!({ "name": name });
		match self.call::<IdResponse>(Method::POST, "projects", org_id, Some(body)).await {
			Ok(created) => Ok(Some(created.id)),
			Err(e) if has_status(&e, StatusCode::CONFLICT) => Ok(None),
			Err(e) => Err(e.context("creating project")),
		}
	}

	async fn find_project(&self, org_id: &str, name: &str) -> anyhow::Result<Option<Project>> {
		let query = json!({ "name": name, "method": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE" });
		let projects: Vec<ApiProject> = self
			.list_paged("management/v1/projects/_search", org_id, json!([{ "nameQuery": query }]))
			.await
			.context("searching existing projects")?;
		// Never adopt anything we did not ask for.
		Ok(projects
			.into_iter()
			.find(|project| project.name.eq_ignore_ascii_case(name))
			.map(Project::from))
	}

	async fn is_project_active(&self, org_id: &str, project_id: &str) -> anyhow::Result<bool> {
		#[derive(Deserialize)]
		struct Found {
			project: ApiProject,
		}
		let path = format!("projects/{project_id}");
		match self.call::<Found>(Method::GET, &path, org_id, None).await {
			Ok(found) => Ok(Project::from(found.project).active),
			Err(e) if has_status(&e, StatusCode::NOT_FOUND) => Ok(false),
			Err(e) => Err(e.context(format!("looking up project {project_id}"))),
		}
	}

	async fn reactivate_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()> {
		self.restore(&format!("management/v1/projects/{project_id}/_reactivate"), Some(org_id))
			.await
			.context("reactivating project")
	}

	async fn deactivate_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()> {
		let path = format!("projects/{project_id}/_deactivate");
		self.call::<IgnoredAny>(Method::POST, &path, org_id, None)
			.await
			.with_context(|| format!("deactivating project {project_id}"))?;
		Ok(())
	}

	async fn delete_project(&self, org_id: &str, project_id: &str) -> anyhow::Result<()> {
		self.delete(&format!("projects/{project_id}"), org_id, None)
			.await
			.with_context(|| format!("removing project {project_id}"))
	}

	async fn set_project_owner(
		&self,
		org_id: &str,
		project_id: &str,
		user_id: &str,
	) -> anyhow::Result<()> {
		let members = format!("management/v1/projects/{project_id}/members");
		self.ensure_member(&members, Some(org_id), user_id, &["PROJECT_OWNER"])
			.await
			.context("making service account project owner")
	}

	async fn set_instance_roles(&self, user_id: &str, roles: &[String]) -> anyhow::Result<()> {
		self.ensure_member("admin/v1/members", None, user_id, roles)
			.await
			.context("making service account an instance member")
	}

	async fn create_credential(
		&self,
		org_id: &str,
		user_id: &str,
		credential_type: CredentialType,
		expires_at: &str,
	) -> anyhow::Result<Credential> {
		match credential_type {
			CredentialType::Pat => {
				#[derive(Deserialize)]
				struct Created {
					token: String,
				}
				let path = format!("users/{user_id}/pats");
				let body = json!({ "expirationDate": expires_at });
				let created: Created = self
					.call(Method::POST, &path, org_id, Some(body))
					.await
					.context("creating personal access token")?;
				Ok(Credential::Pat(created.token))
			}
			CredentialType::Key => {
				#[derive(Deserialize)]
				struct Created {
					/// The key file, base64-encoded.
					#[serde(rename = "keyDetails")]
					key_details: String,
				}
				let path = format!("users/{user_id}/keys");
				let body = json!({ "type": "KEY_TYPE_JSON", "expirationDate": expires_at });
				let created: Created = self
					.call(Method::POST, &path, org_id, Some(body))
					.await
					.context("creating machine key")?;
				let key_file =
					BASE64_STANDARD.decode(created.key_details).context("decoding machine key")?;
				let key = serde_json::from_slice(&key_file).context("decoding machine key")?;
				Ok(Credential::Key(key))
			}
		}
	}

	async fn delete_expired_credentials(&self, org_id: &str, user_id: &str) -> anyhow::Result<()> {
		let now = OffsetDateTime::now_utc();
		for kind in ["pats", "keys"] {
			let credentials: Vec<Expiring> = self
				.list_paged(
					&format!("management/v1/users/{user_id}/{kind}/_search"),
					org_id,
					json!([]),
				)
				.await?;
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

	async fn last_credential_issued(
		&self,
		org_id: &str,
		user_id: &str,
	) -> anyhow::Result<Option<OffsetDateTime>> {
		let mut newest = None;
		for kind in ["pats", "keys"] {
			let credentials: Vec<Dated> = self
				.list_paged(
					&format!("management/v1/users/{user_id}/{kind}/_search"),
					org_id,
					json!([]),
				)
				.await
				.with_context(|| format!("listing {kind}"))?;
			for credential in credentials {
				let issued = OffsetDateTime::parse(&credential.details.creation_date, &Rfc3339)
					.context("parsing the creation date of a credential")?;
				newest = newest.max(Some(issued));
			}
		}
		Ok(newest)
	}
}
