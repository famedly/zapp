// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP: one route that exchanges a token for a credential.

use std::sync::Arc;

use axum::{
	Json, Router,
	extract::{Query, Request, State, rejection::QueryRejection},
	http::{HeaderMap, HeaderValue, StatusCode, header},
	middleware::{self, Next},
	response::{IntoResponse, Response},
	routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::warn;
use url::Url;

use crate::domain::{
	claims::VerifyError,
	issuance::{Issuance, Refusal},
	ports::{Credential, CredentialType},
};

/// Sent as the `Server` header with every response, including errors, so that
/// even unauthenticated clients get the AGPL source offer: the commit hash
/// (`build.rs`, or the flake in releases) names the exact tree.
pub const SERVER_ID: &str = concat!(
	"zapp/",
	env!("CARGO_PKG_VERSION"),
	" (source available at ",
	env!("CARGO_PKG_REPOSITORY"),
	"/commit/",
	env!("GIT_COMMIT_HASH"),
	")",
);

/// More at once would not fit into the chart's memory limit. A client comes
/// back once in hours.
pub const REQUESTS_AT_ONCE: usize = 32;

pub struct AppState {
	pub issuance: Issuance,
	/// Base URL of the Zitadel instance the credentials are valid for.
	pub zitadel_url: Url,
	/// One for each request under way.
	pub slots: Semaphore,
}

pub fn router(state: Arc<AppState>) -> Router {
	Router::new()
		.route("/", get(|| async { SERVER_ID }))
		.route("/healthz", get(|| async { "ok" }))
		.route("/v1/credentials", post(issue_credentials))
		.layer(middleware::from_fn(source_offer_header))
		.with_state(state)
}

async fn source_offer_header(request: Request, next: Next) -> Response {
	let mut response = next.run(request).await;
	response.headers_mut().insert(header::SERVER, HeaderValue::from_static(SERVER_ID));
	response
}

#[derive(Deserialize)]
struct CredentialsQuery {
	/// Which kind of credential to issue; defaults to a personal access
	/// token.
	#[serde(rename = "type", default)]
	credential_type: CredentialType,
}

#[derive(Serialize)]
struct CredentialsResponse {
	issuer: String,
	/// Base URL of the Zitadel instance the credential is valid for, with
	/// a trailing slash.
	zitadel_url: String,
	username: String,
	user_id: String,
	project_id: String,
	#[serde(rename = "type")]
	credential_type: CredentialType,
	/// The personal access token (`type` = `pat`).
	#[serde(skip_serializing_if = "Option::is_none")]
	secret: Option<String>,
	/// The private key in Zitadel's JSON key file format (`type` = `key`).
	#[serde(skip_serializing_if = "Option::is_none")]
	key: Option<serde_json::Value>,
	/// RFC 3339 timestamp.
	expires_at: String,
}

#[derive(Serialize)]
struct ErrorResponse {
	error: &'static str,
	message: String,
}

enum ApiError {
	Busy,
	BadQuery(QueryRejection),
	MissingBearer,
	Refused(Refusal),
}

impl IntoResponse for ApiError {
	fn into_response(self) -> Response {
		let (status, error, message) = match self {
			ApiError::Busy => (
				StatusCode::SERVICE_UNAVAILABLE,
				"busy",
				"too many requests at once; try again in a moment".to_string(),
			),
			ApiError::BadQuery(e) => (
				StatusCode::BAD_REQUEST,
				"invalid_query",
				format!("{}; `type` must be `pat` (default) or `key`", e.body_text()),
			),
			ApiError::MissingBearer => (
				StatusCode::UNAUTHORIZED,
				"missing_token",
				"Authorization: Bearer <self-issued JWT> header required".to_string(),
			),
			ApiError::Refused(Refusal::Verify(e)) => {
				let (error, message) = match &e {
					VerifyError::MalformedToken(_)
					| VerifyError::MissingIssuer
					| VerifyError::InvalidIssuerDomain(_)
					| VerifyError::InvalidIssuerPath(_)
					| VerifyError::AudienceMismatch { .. } => ("invalid_token", e.to_string()),
					// Found out by asking the issuer: the log has the reason,
					// the caller is not told what answered there.
					_ => (
						"verification_failed",
						"the token could not be verified with its issuer".to_string(),
					),
				};
				(StatusCode::UNAUTHORIZED, error, message)
			}
			ApiError::Refused(Refusal::NotEntitled(issuer)) => (
				StatusCode::FORBIDDEN,
				"issuer_not_entitled",
				format!("issuer {issuer} does not match any configured pattern"),
			),
			ApiError::Refused(Refusal::WrongSubject { issuer, .. }) => (
				StatusCode::FORBIDDEN,
				"issuer_not_entitled",
				format!("issuer {issuer} is entitled for another subject only"),
			),
			ApiError::Refused(Refusal::NameTaken(_)) => (
				StatusCode::CONFLICT,
				"name_taken",
				"this issuer's service account or project name is held by another account; an operator has to resolve it".to_string(),
			),
			ApiError::Refused(Refusal::Zitadel(_)) => (
				StatusCode::BAD_GATEWAY,
				"zitadel_error",
				"failed to provision service account and project in Zitadel".to_string(),
			),
		};
		(status, Json(ErrorResponse { error, message })).into_response()
	}
}

async fn issue_credentials(
	State(state): State<Arc<AppState>>,
	query: Result<Query<CredentialsQuery>, QueryRejection>,
	headers: HeaderMap,
) -> Result<Json<CredentialsResponse>, ApiError> {
	let _slot = state.slots.try_acquire().map_err(|_| {
		warn!(reason = "too many at once", "credential refused");
		ApiError::Busy
	})?;
	let Query(CredentialsQuery { credential_type }) = query.map_err(ApiError::BadQuery)?;
	let token = bearer_token(&headers).ok_or(ApiError::MissingBearer)?;
	let issued = state.issuance.issue(token, credential_type).await.map_err(ApiError::Refused)?;
	let (secret, key) = match issued.credential {
		Credential::Pat(token) => (Some(token), None),
		Credential::Key(key) => (None, Some(key)),
	};
	Ok(Json(CredentialsResponse {
		issuer: issued.issuer,
		zitadel_url: state.zitadel_url.to_string(),
		username: issued.username,
		user_id: issued.user_id,
		project_id: issued.project_id,
		credential_type,
		secret,
		key,
		expires_at: issued.expires_at,
	}))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
	let (scheme, token) = headers.get(header::AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
	let token = token.trim();
	(scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn bearer_scheme_is_case_insensitive() {
		let bearer = |value: &str| {
			let mut headers = HeaderMap::new();
			headers.insert(header::AUTHORIZATION, value.parse().unwrap());
			bearer_token(&headers).map(str::to_string)
		};
		assert_eq!(bearer("bearer abc").as_deref(), Some("abc"));
		assert_eq!(bearer("BEARER  abc").as_deref(), Some("abc"));
		assert_eq!(bearer("Bearer  "), None);
		assert_eq!(bearer("Basic abc"), None);
	}
}
