// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{machine_user, metadata, ok, paths, status, stub};
use crate::domain::{
	gc::{GcConfig, collect},
	provisioning::Provisioner,
};

/// The calls one pass makes over an account in `state`, created in 2000,
/// whose tokens are `pats` and which records project 1 (gone) and project 2
/// (active).
async fn pass(state: &'static str, pats: Value, soft: u64, hard: u64) -> Vec<String> {
	let (zitadel, calls) = stub(move |call, _| match call {
		"POST /v2/users" => {
			let mut user = machine_user("10", "zapp/a.example");
			user["state"] = json!(state);
			ok(json!({"result": [user]}))
		}
		"POST /management/v1/users/10/metadata/_search" => {
			metadata(&[("origin", "https://a.example"), ("creator.1", "1"), ("creator.2", "1")])
		}
		"POST /management/v1/users/10/pats/_search" => ok(json!({"result": pats})),
		"GET /management/v1/projects/1" | "DELETE /management/v1/projects/1" => {
			status(StatusCode::NOT_FOUND)
		}
		"GET /management/v1/projects/2" => {
			ok(json!({"project": {"id": "2", "state": "PROJECT_STATE_ACTIVE"}}))
		}
		"POST /management/v1/users/10/keys/_search"
		| "POST /v2/users/10/deactivate"
		| "POST /management/v1/projects/2/_deactivate"
		| "DELETE /management/v1/projects/2"
		| "DELETE /v2/users/10" => ok(json!({})),
		_ => status(StatusCode::IM_A_TEAPOT),
	})
	.await;
	let hours = |n: u64| Duration::from_secs(n * 3600);
	let config = GcConfig { interval: hours(1), soft: hours(soft), hard: hours(hard) };
	collect(&config, &Provisioner::new(Box::new(zitadel)), "1").await.unwrap();
	paths(&calls)
}

const ACTIVE: &str = "USER_STATE_ACTIVE";

/// The calls that find out an account's age.
const JUDGE: [&str; 4] = [
	"POST /v2/users",
	"POST /management/v1/users/10/metadata/_search",
	"POST /management/v1/users/10/pats/_search",
	"POST /management/v1/users/10/keys/_search",
];

const DEACTIVATE: [&str; 5] = [
	"POST /management/v1/users/10/metadata/_search",
	"POST /v2/users/10/deactivate",
	"GET /management/v1/projects/1",
	"GET /management/v1/projects/2",
	"POST /management/v1/projects/2/_deactivate",
];

#[tokio::test]
async fn soft_collection_only_deactivates() {
	let calls = pass(ACTIVE, json!([]), 1, 1_000_000).await;
	assert_eq!(calls, [JUDGE.as_slice(), &DEACTIVATE].concat());
}

#[tokio::test]
async fn hard_collection_first_deactivates_an_active_account() {
	let calls = pass(ACTIVE, json!([]), 1, 1).await;
	assert_eq!(calls, [JUDGE.as_slice(), &DEACTIVATE].concat());
}

#[tokio::test]
async fn hard_collection_deletes_projects_then_the_account() {
	let deletes = [
		"POST /management/v1/users/10/metadata/_search",
		"DELETE /management/v1/projects/1",
		"DELETE /management/v1/projects/2",
		"DELETE /v2/users/10",
	];
	let calls = pass("USER_STATE_INACTIVE", json!([]), 1, 1).await;
	assert_eq!(calls, [JUDGE.as_slice(), &deletes].concat());
}

#[tokio::test]
async fn recent_credential_protects_an_old_account() {
	let recent = json!([
		{"details": {"creationDate": "2000-01-01T00:00:00Z"}},
		{"details": {"creationDate": "2999-01-01T00:00:00.123456Z"}},
	]);
	assert_eq!(pass(ACTIVE, recent, 1, 1).await, JUDGE);
}

#[tokio::test]
async fn unreadable_credential_dates_protect_an_account() {
	for details in [json!({}), json!({"creationDate": "yesterday"})] {
		let calls = pass("USER_STATE_INACTIVE", json!([{"details": details}]), 1, 1).await;
		assert!(JUDGE.starts_with(&calls.iter().map(String::as_str).collect::<Vec<_>>()));
	}
}
