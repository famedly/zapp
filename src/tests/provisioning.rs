// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde_json::json;

use super::{Calls, machine_user, metadata, ok, paths, status, stub};
use crate::{
	adapters::zitadel::ZitadelClient,
	domain::{
		ports::{Credential, CredentialType, Zitadel as _},
		provisioning::{NameTaken, Provisioned, Provisioner},
	},
};

const NAME: &str = "zapp/a.example";
const ISSUER: &str = "https://a.example";

async fn provision(zitadel: ZitadelClient) -> anyhow::Result<Provisioned> {
	Provisioner::new(Box::new(zitadel))
		.provision("1", NAME, ISSUER, Duration::from_secs(3600), &[], CredentialType::Pat)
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

	let provisioned = provision(zitadel).await.unwrap();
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

	let error = provision(zitadel).await.unwrap_err();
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

	let error = provision(zitadel).await.unwrap_err();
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

	let error = provision(zitadel).await.unwrap_err();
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

	assert_eq!(provision(zitadel).await.unwrap().project_id, "5");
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

	provision(zitadel).await.unwrap_err();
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

	provision(zitadel).await.unwrap_err();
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
		"POST /management/v1/projects/_search" => {
			ok(json!({"result": [{"id": "2", "name": NAME, "state": "PROJECT_STATE_INACTIVE"}]}))
		}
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
	let provisioned = Provisioner::new(Box::new(zitadel))
		.provision("1", NAME, ISSUER, hour, &roles, CredentialType::Key)
		.await
		.unwrap();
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
	assert!(zitadel.reactivate_user("10").await.is_err());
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

		let error = provision(zitadel).await.unwrap_err();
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

	let error = provision(zitadel).await.unwrap_err();
	assert!(error.is::<NameTaken>(), "{error:#}");
}

#[tokio::test]
async fn a_stop_waits_for_an_account_that_is_being_made() {
	let (zitadel, calls) = stub(|call, _| match call {
		"POST /management/v1/users/machine" => ok(json!({"userId": "10"})),
		"POST /management/v1/projects" => ok(json!({"id": "5"})),
		"POST /management/v1/users/10/pats" => ok(json!({"token": "secret"})),
		_ => ok(json!({})),
	})
	.await;
	let provisioner = Arc::new(Provisioner::new(Box::new(zitadel)));
	// Its client is gone: nobody waits for the task.
	let task = tokio::spawn({
		let provisioner = provisioner.clone();
		async move {
			let hour = Duration::from_secs(3600);
			provisioner.provision("1", NAME, ISSUER, hour, &[], CredentialType::Pat).await
		}
	});
	while calls.lock().unwrap().is_empty() {
		tokio::task::yield_now().await;
	}
	provisioner.finish().await;
	assert!(paths(&calls).contains(&"POST /management/v1/users/10/pats".to_string()));
	task.await.unwrap().unwrap();
}
