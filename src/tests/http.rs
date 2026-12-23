// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
	time::Duration,
};

use axum::{
	Json, Router,
	http::{HeaderMap, StatusCode, header},
};
use base64::{Engine as _, prelude::*};
use serde_json::{Value, json};

use super::{ok, status, stub};
use crate::{
	adapters::{
		discovery::{
			DomainVerifier,
			tests::{discovery, now, serve_issuer, sign, test_keypair},
		},
		http::{AppState, router},
		zitadel::ZitadelClient,
	},
	config::VerificationConfig,
	domain::{
		grants::{Grant, Grants},
		issuance::Issuance,
		provisioning::Provisioner,
	},
};

/// Serves `router` on a local port and returns its URL.
async fn serve(router: Router) -> String {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
	url
}

fn grant(pattern: &str) -> Grant {
	Grant {
		pattern: pattern.to_string(),
		org_id: "1".to_string(),
		duration: None,
		instance_roles: Vec::new(),
		subject: None,
	}
}

/// zapp entitling `issuers`, in front of a Zitadel that provisions nothing.
async fn zapp(issuers: &[&str]) -> Arc<AppState> {
	zapp_with(issuers.iter().map(|issuer| grant(issuer)).collect(), Some("zapp-insecure/")).await
}

async fn zapp_with(grants: Vec<Grant>, account_prefix_http: Option<&str>) -> Arc<AppState> {
	let (zitadel, _) = stub(|_, _| status(StatusCode::NOT_FOUND)).await;
	zapp_at(zitadel, grants, account_prefix_http)
}

fn zapp_at(
	zitadel: ZitadelClient,
	grants: Vec<Grant>,
	account_prefix_http: Option<&str>,
) -> Arc<AppState> {
	let verification = VerificationConfig { audience: "zapp".to_string(), timeout_secs: 10 };
	Arc::new(AppState {
		issuance: Issuance {
			grants: Grants {
				grants,
				default_duration: Duration::from_secs(3600),
				account_prefix_https: "zapp/".to_string(),
				account_prefix_http: account_prefix_http.map(str::to_string),
			},
			verifier: Box::new(DomainVerifier::new(&verification).unwrap()),
			provisioner: Arc::new(Provisioner::new(Box::new(zitadel))),
		},
		zitadel_url: "https://auth.example/".parse().unwrap(),
	})
}

/// POSTs `token` to the router.
async fn post(state: &Arc<AppState>, query: &str, token: &str) -> (StatusCode, HeaderMap, Value) {
	let url = serve(router(state.clone())).await;
	let response = reqwest::Client::new()
		.post(format!("{url}/v1/credentials{query}"))
		.bearer_auth(token)
		.send()
		.await
		.unwrap();
	let (status, headers) = (response.status(), response.headers().clone());
	(status, headers, serde_json::from_str(&response.text().await.unwrap()).unwrap())
}

/// The answer to an unsigned token naming `issuer`.
async fn answer(state: &Arc<AppState>, issuer: &str) -> (StatusCode, Value) {
	let part = |json: Value| BASE64_URL_SAFE_NO_PAD.encode(json.to_string());
	let token = format!(
		"{}.{}.signature",
		part(json!({"alg": "RS256"})),
		part(json!({"iss": issuer, "aud": "zapp"}))
	);
	let (status, _, body) = post(state, "", &token).await;
	(status, body)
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
	assert_eq!((status, &body["error"]), (StatusCode::FORBIDDEN, &json!("issuer_not_entitled")));
	assert_eq!(requests.load(Ordering::SeqCst), 0, "not contacted");

	// Without an http prefix, an http issuer is not contacted.
	let (status, body) = answer(&zapp_with(vec![grant(&issuer)], None).await, &issuer).await;
	assert_eq!((status, &body["error"]), (StatusCode::FORBIDDEN, &json!("issuer_not_entitled")));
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
async fn pinned_subject_is_enforced() {
	let (key, jwks) = test_keypair();
	let issuer = serve_issuer(&jwks, discovery).await;
	let pinned =
		Grant { subject: Some("system:serviceaccount:ad:ad".to_string()), ..grant(&issuer) };
	let state = zapp_with(vec![pinned], Some("zapp-insecure/")).await;
	let token = |sub: &str| {
		sign(&key, "test", json!({"iss": issuer, "aud": "zapp", "sub": sub, "exp": now() + 300}))
	};

	let (status, _, body) = post(&state, "", &token("system:serviceaccount:default:other")).await;
	assert_eq!((status, &body["error"]), (StatusCode::FORBIDDEN, &json!("issuer_not_entitled")));
	// The pinned subject gets through to the mock Zitadel.
	let (_, _, body) = post(&state, "", &token("system:serviceaccount:ad:ad")).await;
	assert_eq!(body["error"], "zitadel_error");
}

/// POSTs a valid token to the router in front of a Zitadel whose answer to
/// creating an account is `account`.
async fn post_credentials(
	query: &str,
	account: (StatusCode, Value),
) -> (StatusCode, HeaderMap, Value) {
	let (key, jwks) = test_keypair();
	let issuer = serve_issuer(&jwks, discovery).await;
	let token = sign(&key, "test", json!({"iss": issuer, "aud": "zapp", "exp": now() + 300}));
	let name = issuer.replace("http://", "zapp-insecure/");
	let (zitadel, _) = stub(move |call, _| match call {
		"POST /management/v1/users/machine" => account.clone(),
		"POST /v2/users" => {
			ok(json!({"result": [{"userId": "10", "username": name, "human": {}}]}))
		}
		"POST /management/v1/projects" => ok(json!({"id": "5"})),
		"POST /management/v1/users/10/pats" => ok(json!({"token": "secret"})),
		_ => ok(json!({})),
	})
	.await;
	let state = zapp_at(zitadel, vec![grant(&issuer)], Some("zapp-insecure/"));
	post(&state, query, &token).await
}

#[tokio::test]
async fn credentials_endpoint_answers() {
	let created = || ok(json!({"userId": "10"}));

	let (status, headers, body) = post_credentials("?type=pat", created()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!((&body["type"], &body["secret"]), (&json!("pat"), &json!("secret")));
	assert_eq!((&body["user_id"], &body["project_id"]), (&json!("10"), &json!("5")));
	assert_eq!(body["zitadel_url"], "https://auth.example/");
	assert!(body.get("key").is_none(), "{body}");
	let source = concat!(env!("CARGO_PKG_REPOSITORY"), "/commit/", env!("GIT_COMMIT_HASH"));
	assert!(headers[header::SERVER].to_str().unwrap().contains(source));

	let (status, _, body) = post_credentials("?type=nope", created()).await;
	assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_query")));

	// A human user holds the name.
	let conflict = (StatusCode::CONFLICT, json!({}));
	let (status, _, body) = post_credentials("", conflict).await;
	assert_eq!((status, &body["error"]), (StatusCode::CONFLICT, &json!("name_taken")));
}
