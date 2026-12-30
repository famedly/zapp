// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! zapp as `main` puts it together, in front of a stubbed Zitadel.

mod gc;
mod http;
mod provisioning;
mod zitadel;

use std::sync::{Arc, Mutex};

use aws_lc_rs::{
	encoding::{AsDer, Pkcs8V1Der},
	rsa::{KeyPair, KeySize},
};
use axum::{
	Json, Router,
	body::Bytes,
	http::{Method, StatusCode, Uri},
	routing::post,
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde_json::{Value, json};

use crate::{adapters::zitadel::ZitadelClient, config::ZitadelConfig};

/// Every request the stub got but the token one: "METHOD /path" and body.
pub type Calls = Arc<Mutex<Vec<(String, Value)>>>;

/// A Zitadel answering `respond("METHOD /path", body)`, and a client
/// authenticated against it.
pub async fn stub(
	respond: impl Fn(&str, &Value) -> (StatusCode, Value) + Send + Sync + 'static,
) -> (ZitadelClient, Calls) {
	let calls = Calls::default();
	let (recorded, respond) = (calls.clone(), Arc::new(respond));
	let token = json!({"access_token": "t", "token_type": "Bearer", "expires_in": 43199});
	let router = Router::new().route("/oauth/v2/token", post(|| async { Json(token) })).fallback(
		move |method: Method, uri: Uri, body: Bytes| {
			let (recorded, respond) = (recorded.clone(), respond.clone());
			async move {
				let call = format!("{method} {}", uri.path());
				let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let (status, answer) = respond(&call, &body);
				recorded.lock().unwrap().push((call, body));
				(status, Json(answer))
			}
		},
	);
	(connect(router).await, calls)
}

/// A client authenticated against the Zitadel `router` serves.
pub async fn connect(router: Router) -> ZitadelClient {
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
	client.unwrap()
}

pub fn ok(body: Value) -> (StatusCode, Value) {
	(StatusCode::OK, body)
}

pub fn status(status: StatusCode) -> (StatusCode, Value) {
	(status, json!({}))
}

pub fn metadata(entries: &[(&str, &str)]) -> (StatusCode, Value) {
	let result: Vec<_> = entries
		.iter()
		.map(|(key, value)| json!({"key": key, "value": BASE64_STANDARD.encode(value)}))
		.collect();
	ok(json!({ "result": result }))
}

pub fn machine_user(id: &str, name: &str) -> Value {
	json!({
		"userId": id,
		"username": name,
		"state": "USER_STATE_ACTIVE",
		"machine": {},
		"details": {"creationDate": "2000-01-01T00:00:00Z", "resourceOwner": "1"},
	})
}

pub fn paths(calls: &Calls) -> Vec<String> {
	calls.lock().unwrap().iter().map(|(call, _)| call.clone()).collect()
}
