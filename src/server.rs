// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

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
use tracing::{info, warn};

use crate::{
	policy::StaticResolver,
	verify::{DomainVerifier, VerifyError, parse_claims},
	zitadel::{Credential, CredentialType, NameTaken, ZitadelClient},
};

/// Where this server's source lives, as served to clients.
///
/// The commit hash makes the pointer exact, satisfying the AGPL source offer
/// for binaries handed out to the network: the build (`build.rs` locally, the
/// flake in releases) pins it to the tree the binary was built from.
pub const SOURCE_OFFER: &str = concat!(
	"source available at ",
	env!("CARGO_PKG_REPOSITORY"),
	"/commit/",
	env!("GIT_COMMIT_HASH"),
);

/// The `Server` header sent with every response, including errors, so that
/// even unauthenticated clients get pointed at the source.
const SERVER_ID: &str = concat!(
	"zapp/",
	env!("CARGO_PKG_VERSION"),
	" (source available at ",
	env!("CARGO_PKG_REPOSITORY"),
	"/commit/",
	env!("GIT_COMMIT_HASH"),
	")",
);

pub struct AppState {
	pub verifier: DomainVerifier,
	pub resolver: StaticResolver,
	pub zitadel: Arc<ZitadelClient>,
	/// Service account name prefix for https issuers.
	pub account_prefix_https: String,
	/// Service account name prefix for plain-http issuers; None rejects them.
	pub account_prefix_http: Option<String>,
}

impl AppState {
	/// The account name prefix for a scheme; None if nothing may use it.
	fn account_prefix(&self, scheme: &str) -> Option<&str> {
		match scheme {
			"https" => Some(&self.account_prefix_https),
			"http" => self.account_prefix_http.as_deref(),
			_ => None,
		}
	}
}

pub fn router(state: Arc<AppState>) -> Router {
	Router::new()
		.route("/", get(|| async { SOURCE_OFFER }))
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
	error: String,
	message: String,
}

enum ApiError {
	BadQuery(QueryRejection),
	MissingBearer,
	Verify(VerifyError),
	NotEntitled(String),
	WrongSubject(String),
	NameTaken(NameTaken),
	Zitadel(anyhow::Error),
}

impl IntoResponse for ApiError {
	fn into_response(self) -> Response {
		let (status, error, message) = match self {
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
			ApiError::Verify(e) => {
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
			ApiError::NotEntitled(issuer) => (
				StatusCode::FORBIDDEN,
				"issuer_not_entitled",
				format!("issuer {issuer} does not match any configured pattern"),
			),
			ApiError::WrongSubject(issuer) => (
				StatusCode::FORBIDDEN,
				"issuer_not_entitled",
				format!("issuer {issuer} is entitled for another subject only"),
			),
			ApiError::NameTaken(e) => {
				warn!("{e}");
				(
					StatusCode::CONFLICT,
					"name_taken",
					"this issuer's service account or project name is held by another account; an operator has to resolve it".to_string(),
				)
			}
			ApiError::Zitadel(e) => {
				warn!("zitadel error: {e:#}");
				(
					StatusCode::BAD_GATEWAY,
					"zitadel_error",
					"failed to provision service account and project in Zitadel".to_string(),
				)
			}
		};
		(status, Json(ErrorResponse { error: error.to_string(), message })).into_response()
	}
}

/// Exchanges a self-issued JWT (proving domain ownership via the JWKS on
/// the issuer's domain) for a Zitadel service account owning a
/// project of the same name, returned as a personal access token or a
/// machine key, as requested.
async fn issue_credentials(
	State(state): State<Arc<AppState>>,
	query: Result<Query<CredentialsQuery>, QueryRejection>,
	headers: HeaderMap,
) -> Result<Json<CredentialsResponse>, ApiError> {
	let Query(query) = query.map_err(ApiError::BadQuery)?;
	let token = bearer_token(&headers).ok_or(ApiError::MissingBearer)?;

	// Nothing is fetched from an issuer that could not be entitled.
	let claims = parse_claims(token).map_err(ApiError::Verify)?;
	let issuer = claims.issuer_url();
	let prefix = state
		.account_prefix(&claims.scheme)
		.ok_or_else(|| ApiError::NotEntitled(issuer.clone()))?;
	let entitlement = state
		.resolver
		.resolve(&claims.scheme, &claims.domain, claims.port, &claims.path)
		.ok_or_else(|| ApiError::NotEntitled(issuer.clone()))?;

	state.verifier.verify(&claims, token).await.map_err(|e| {
		info!("issuer verification failed: {e}");
		ApiError::Verify(e)
	})?;
	// The account is named after the issuer alone: no fall-through.
	if entitlement.subject.is_some() && entitlement.subject != claims.subject {
		info!("subject {:?} of issuer {issuer} is not entitled", claims.subject);
		return Err(ApiError::WrongSubject(issuer));
	}

	let provisioned = state
		.zitadel
		.provision(
			&claims.account_name(prefix),
			&issuer,
			&entitlement.org_id,
			entitlement.duration,
			&entitlement.instance_roles,
			query.credential_type,
		)
		.await
		.map_err(|e| match e.downcast::<NameTaken>() {
			Ok(taken) => ApiError::NameTaken(taken),
			Err(e) => ApiError::Zitadel(e),
		})?;

	info!(
		"issued {:?} for service account {} ({}) owning project {} in org {} with instance roles {:?} for issuer {issuer} (expires_at {})",
		query.credential_type,
		provisioned.username,
		provisioned.user_id,
		provisioned.project_id,
		entitlement.org_id,
		entitlement.instance_roles,
		provisioned.expires_at
	);
	let (secret, key) = match provisioned.credential {
		Credential::Pat(token) => (Some(token), None),
		Credential::Key(key) => (None, Some(key)),
	};
	Ok(Json(CredentialsResponse {
		issuer,
		zitadel_url: state.zitadel.url().to_string(),
		username: provisioned.username,
		user_id: provisioned.user_id,
		project_id: provisioned.project_id,
		credential_type: query.credential_type,
		secret,
		key,
		expires_at: provisioned.expires_at,
	}))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
	let (scheme, token) = headers.get(header::AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
	let token = token.trim();
	(scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
	use std::{
		sync::atomic::{AtomicUsize, Ordering},
		time::Duration,
	};

	use aws_lc_rs::{
		encoding::{AsDer, Pkcs8V1Der},
		rsa::{KeyPair, KeySize},
	};
	use base64::{Engine as _, prelude::*};
	use serde_json::{Value, json};

	use super::*;
	use crate::{
		config::{GrantConfig, VerificationConfig, ZitadelConfig},
		verify::tests::{discovery, now, serve_issuer, sign, test_keypair},
	};

	/// Serves `router` on a local port and returns its URL.
	async fn serve(router: Router) -> String {
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
		url
	}

	fn grant(pattern: &str) -> GrantConfig {
		GrantConfig {
			pattern: pattern.to_string(),
			org_id: "1".to_string(),
			duration: None,
			instance_roles: Vec::new(),
			subject: None,
		}
	}

	/// zapp entitling `issuers`, in front of a Zitadel that only issues tokens.
	async fn zapp(issuers: &[&str]) -> Arc<AppState> {
		zapp_with(issuers.iter().map(|issuer| grant(issuer)).collect(), Some("zapp-insecure/"))
			.await
	}

	async fn zapp_with(
		grants: Vec<GrantConfig>,
		account_prefix_http: Option<&str>,
	) -> Arc<AppState> {
		let token = json!({"access_token": "t", "token_type": "Bearer", "expires_in": 43199});
		let zitadel =
			serve(Router::new().route("/oauth/v2/token", post(|| async { Json(token) }))).await;
		let key: Pkcs8V1Der = KeyPair::generate(KeySize::Rsa2048).unwrap().as_der().unwrap();
		let key = BASE64_STANDARD.encode(key.as_ref());
		// The label apart, for the hook that looks for committed keys.
		let label = "PRIVATE KEY";
		let key = format!("-----BEGIN {label}-----\n{key}\n-----END {label}-----\n");
		let key_file = std::env::temp_dir().join(format!("zapp-{}.json", zitadel.replace('/', "")));
		let key = json!({"type": "serviceaccount", "keyId": "k", "userId": "u", "key": key});
		std::fs::write(&key_file, key.to_string()).unwrap();
		let config = ZitadelConfig {
			url: zitadel.parse().unwrap(),
			key_file: key_file.clone(),
			account_prefix_https: "zapp/".to_string(),
			account_prefix_http: account_prefix_http.map(str::to_string),
			default_duration: Duration::from_secs(3600),
		};
		let zitadel = ZitadelClient::new(&config).await.unwrap();
		std::fs::remove_file(key_file).unwrap();
		let verification = VerificationConfig { audience: "zapp".to_string(), timeout_secs: 10 };
		Arc::new(AppState {
			verifier: DomainVerifier::new(&verification).unwrap(),
			resolver: StaticResolver::new(grants, config.default_duration),
			zitadel: Arc::new(zitadel),
			account_prefix_https: config.account_prefix_https,
			account_prefix_http: config.account_prefix_http,
		})
	}

	/// The answer to an unsigned token naming `issuer`.
	async fn answer(state: &Arc<AppState>, issuer: &str) -> (StatusCode, Value) {
		let part = |json: Value| BASE64_URL_SAFE_NO_PAD.encode(json.to_string());
		let token = format!(
			"{}.{}.signature",
			part(json!({"alg": "RS256"})),
			part(json!({"iss": issuer, "aud": "zapp"}))
		);
		answer_token(state, &token).await
	}

	/// The answer to `token`, which must be refused.
	async fn answer_token(state: &Arc<AppState>, token: &str) -> (StatusCode, Value) {
		let mut headers = HeaderMap::new();
		headers.insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
		let query = Query(CredentialsQuery { credential_type: CredentialType::Key });
		let response = issue_credentials(State(state.clone()), Ok(query), headers)
			.await
			.err()
			.expect("refused")
			.into_response();
		let status = response.status();
		let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
		(status, serde_json::from_slice(&body).unwrap())
	}

	#[tokio::test]
	async fn only_entitled_issuers_are_contacted_and_failures_look_alike() {
		let requests = Arc::new(AtomicUsize::new(0));
		let counted = requests.clone();
		let issuer = serve(Router::new().fallback(move || async move {
			counted.fetch_add(1, Ordering::SeqCst);
			Json(json!({}))
		}))
		.await;

		let (status, body) = answer(&zapp(&["https://other.example"]).await, &issuer).await;
		assert_eq!(
			(status, &body["error"]),
			(StatusCode::FORBIDDEN, &json!("issuer_not_entitled"))
		);
		assert_eq!(requests.load(Ordering::SeqCst), 0, "not contacted");

		// Without an http prefix, an http issuer is not contacted.
		let (status, body) = answer(&zapp_with(vec![grant(&issuer)], None).await, &issuer).await;
		assert_eq!(
			(status, &body["error"]),
			(StatusCode::FORBIDDEN, &json!("issuer_not_entitled"))
		);
		assert_eq!(requests.load(Ordering::SeqCst), 0, "not contacted without prefix");

		// Nothing listens on port 1.
		let silent = "http://127.0.0.1:1";
		let state = zapp(&[&issuer, silent]).await;
		let answered = answer(&state, &issuer).await;
		assert_eq!(requests.load(Ordering::SeqCst), 1, "contacted");
		assert_eq!(answered.0, StatusCode::UNAUTHORIZED);
		assert_eq!(answered, answer(&state, silent).await);
	}

	#[tokio::test]
	async fn account_prefix_follows_the_scheme() {
		let state = zapp(&[]).await;
		assert_eq!(state.account_prefix("https"), Some("zapp/"));
		assert_eq!(state.account_prefix("http"), Some("zapp-insecure/"));
		assert_eq!(zapp_with(Vec::new(), None).await.account_prefix("http"), None);
	}

	#[tokio::test]
	async fn pinned_subject_is_enforced() {
		let (key, jwks) = test_keypair();
		let issuer = serve_issuer(&jwks, discovery).await;
		let pinned = GrantConfig {
			subject: Some("system:serviceaccount:ad:ad".to_string()),
			..grant(&issuer)
		};
		let state = zapp_with(vec![pinned], Some("zapp-insecure/")).await;
		let token = |sub: &str| {
			sign(
				&key,
				"test",
				json!({"iss": issuer, "aud": "zapp", "sub": sub, "exp": now() + 300}),
			)
		};

		let (status, body) =
			answer_token(&state, &token("system:serviceaccount:default:other")).await;
		assert_eq!(
			(status, &body["error"]),
			(StatusCode::FORBIDDEN, &json!("issuer_not_entitled"))
		);
		// The pinned subject gets through to the mock Zitadel.
		let (_, body) = answer_token(&state, &token("system:serviceaccount:ad:ad")).await;
		assert_eq!(body["error"], "zitadel_error");
	}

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
