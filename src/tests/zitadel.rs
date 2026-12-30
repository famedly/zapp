// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::{
	Arc,
	atomic::{AtomicU32, Ordering},
};

use axum::{
	Json, Router,
	body::Bytes,
	http::{HeaderMap, StatusCode},
	response::Redirect,
	routing::{delete, post},
};
use base64::{Engine as _, prelude::*};
use serde_json::{Value, json};
use url::form_urlencoded;

use super::{connect, machine_user, ok, stub};
use crate::domain::ports::{User, UserState, Zitadel as _};

/// Zitadel ignores a query it does not know and answers with everything.
#[tokio::test]
async fn searches_name_what_they_look_for() {
	let (zitadel, calls) = stub(|_, _| ok(json!({"result": []}))).await;
	zitadel.find_user("1", "zapp/a").await.unwrap();
	zitadel.list_service_accounts("1").await.unwrap();
	zitadel.find_project("1", "zapp/a").await.unwrap();
	zitadel.set_user_metadata("1", "10", "origin", "https://a").await.unwrap();

	let page = json!({"offset": "0", "limit": 100, "asc": true});
	let method = "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE";
	let search = |path: &str, queries: Value| {
		(format!("POST {path}"), json!({"query": page, "queries": queries}))
	};
	assert_eq!(
		*calls.lock().unwrap(),
		[
			search(
				"/v2/users",
				json!([{"userNameQuery": {"userName": "zapp/a", "method": method}}])
			),
			search(
				"/v2/users",
				json!([
					{"typeQuery": {"type": "TYPE_MACHINE"}},
					{"organizationIdQuery": {"organizationId": "1"}},
				])
			),
			search(
				"/management/v1/projects/_search",
				json!([{"nameQuery": {"name": "zapp/a", "method": method}}])
			),
			(
				"POST /management/v1/users/10/metadata/origin".to_string(),
				json!({"value": BASE64_STANDARD.encode("https://a")})
			),
		]
	);
}

#[tokio::test]
async fn lists_every_page() {
	let (zitadel, calls) = stub(|_, body| {
		let users = if body["query"]["offset"] == "0" { 100 } else { 1 };
		ok(json!({"result": vec![machine_user("10", "zapp/a"); users]}))
	})
	.await;
	let users = zitadel.list_service_accounts("1").await.unwrap();
	assert_eq!((users.len(), calls.lock().unwrap().len()), (101, 2));
	let User { username, is_machine, state, org_id, created_at, .. } = &users[0];
	assert_eq!((username.as_str(), *is_machine, *state), ("zapp/a", true, UserState::Active));
	assert_eq!((org_id.as_deref(), created_at.unwrap().year()), (Some("1"), 2000));
}

/// The bearer tokens a Zitadel sees whose tokens live `expires_in` seconds,
/// over three requests.
async fn bearers(expires_in: u32) -> Vec<String> {
	let issued = Arc::new(AtomicU32::new(0));
	let token = move |body: Bytes| async move {
		let form: Vec<_> = form_urlencoded::parse(&body).collect();
		let [(_, grant_type), (_, scope), (_, assertion)] = form.as_slice() else {
			panic!("{form:?}")
		};
		assert_eq!(grant_type, "urn:ietf:params:oauth:grant-type:jwt-bearer");
		assert!(scope.contains("urn:zitadel:iam:org:project:id:zitadel:aud"), "{scope}");
		let payload = assertion.split('.').nth(1).unwrap();
		let claims: Value =
			serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
		assert_eq!([&claims["iss"], &claims["sub"]], ["u", "u"]);
		assert!(!claims["aud"].as_str().unwrap().ends_with('/'), "{claims}");
		let number = issued.fetch_add(1, Ordering::Relaxed);
		Json(json!({"access_token": format!("t{number}"), "expires_in": expires_in}))
	};
	let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
	let record = seen.clone();
	let router = Router::new().route("/oauth/v2/token", post(token)).fallback(
		move |headers: HeaderMap| async move {
			record.lock().unwrap().push(headers["authorization"].to_str().unwrap().to_string());
			Json(json!({}))
		},
	);
	let zitadel = connect(router).await;
	for _ in 0..3 {
		zitadel.delete_user("10").await.unwrap();
	}
	seen.lock().unwrap().clone()
}

#[tokio::test]
async fn access_token_is_renewed_before_it_expires() {
	assert_eq!(bearers(43_199).await, ["Bearer t0"; 3]);
	assert_eq!(bearers(0).await, ["Bearer t1", "Bearer t2", "Bearer t3"]);
}

#[tokio::test]
async fn a_refused_access_token_is_replaced() {
	let issued = Arc::new(AtomicU32::new(0));
	let token = move || async move {
		let number = issued.fetch_add(1, Ordering::Relaxed);
		Json(json!({"access_token": format!("t{number}"), "expires_in": 43_199}))
	};
	// As after Zitadel was set up anew.
	let router = Router::new().route("/oauth/v2/token", post(token)).fallback(
		|headers: HeaderMap| async move {
			let first = headers["authorization"] == "Bearer t0";
			(if first { StatusCode::UNAUTHORIZED } else { StatusCode::OK }, Json(json!({})))
		},
	);
	let zitadel = connect(router).await;
	zitadel.delete_user("10").await.unwrap_err();
	zitadel.delete_user("10").await.unwrap();
}

/// The access token and the signed assertion are for Zitadel alone.
#[tokio::test]
async fn redirects_are_not_followed() {
	let token = json!({"access_token": "t", "expires_in": 43_199});
	let router = Router::new()
		.route("/oauth/v2/token", post(|| async { Json(token) }))
		.route("/elsewhere", delete(|| async { Json(json!({})) }))
		.fallback(|| async { Redirect::temporary("/elsewhere") });
	connect(router).await.delete_user("10").await.unwrap_err();
}
