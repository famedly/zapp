// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! From a self-issued token to a credential.

use std::{sync::Arc, time::Instant};

use tracing::{info, warn};

use crate::domain::{
	claims::{TokenClaims, VerifyError, parse_claims},
	grants::Grants,
	ports::{CredentialType, IssuerVerifier},
	provisioning::{NameTaken, Provisioned, Provisioner},
};

/// Why a token got no credential, in the words of the log.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
	#[error("{0}")]
	Verify(VerifyError),
	/// The issuer.
	#[error("no grant matches the issuer")]
	NotEntitled(String),
	#[error("the grant is for another subject than {subject:?}")]
	WrongSubject { issuer: String, subject: Option<String> },
	#[error("{0:#}")]
	NameTaken(anyhow::Error),
	#[error("{0:#}")]
	Zitadel(anyhow::Error),
}

/// Anybody can send a token with a long issuer in it.
const LOGGED_CHARACTERS: usize = 500;

fn shortened(text: &str) -> String {
	text.chars().take(LOGGED_CHARACTERS).collect()
}

pub struct Issuance {
	pub grants: Grants,
	pub verifier: Box<dyn IssuerVerifier>,
	pub provisioner: Arc<Provisioner>,
}

impl Issuance {
	/// Exchanges a self-issued JWT, which proves ownership of its issuer URL,
	/// for a credential of a service account owning a project of the same name.
	/// Logs what came of it (docs/operations.md).
	pub async fn issue(
		&self,
		token: &str,
		credential_type: CredentialType,
	) -> Result<Provisioned, Refusal> {
		let started = Instant::now();
		let claims = match parse_claims(token) {
			Ok(claims) => claims,
			Err(e) => {
				warn!(reason = shortened(&e.to_string()), "credential refused");
				return Err(Refusal::Verify(e));
			}
		};
		let result = self.issue_to(&claims, token, credential_type).await;
		let issuer = shortened(&claims.issuer_url());
		let seconds = started.elapsed().as_secs_f32();
		match &result {
			Ok(issued) => info!(
				issuer,
				subject = shortened(claims.subject.as_deref().unwrap_or_default()),
				r#type = ?credential_type,
				user_id = issued.user_id,
				project_id = issued.project_id,
				expires_at = issued.expires_at,
				seconds,
				"credential issued"
			),
			Err(refusal) => {
				warn!(
					issuer,
					reason = shortened(&refusal.to_string()),
					seconds,
					"credential refused"
				);
			}
		}
		result
	}

	async fn issue_to(
		&self,
		claims: &TokenClaims,
		token: &str,
		credential_type: CredentialType,
	) -> Result<Provisioned, Refusal> {
		let issuer = claims.issuer_url();
		// Nothing is fetched from an issuer that could not be entitled.
		let entitled =
			self.grants.resolve(claims).ok_or_else(|| Refusal::NotEntitled(issuer.clone()))?;
		let grant = entitled.grant;

		self.verifier.verify(claims, token).await.map_err(Refusal::Verify)?;
		// The account is named after the issuer alone: no fall-through.
		if grant.subject.is_some() && grant.subject != claims.subject {
			return Err(Refusal::WrongSubject { issuer, subject: claims.subject.clone() });
		}

		// In a task of its own: a client that disconnects must not stop it
		// between two writes, past its cleanup.
		tokio::spawn({
			let provisioner = self.provisioner.clone();
			let (org_id, instance_roles) = (grant.org_id.clone(), grant.instance_roles.clone());
			let (name, duration) = (entitled.account_name, entitled.duration);
			async move {
				provisioner
					.provision(&org_id, &name, &issuer, duration, &instance_roles, credential_type)
					.await
			}
		})
		.await
		.unwrap_or_else(|panicked| Err(panicked.into()))
		.map_err(|e| if e.is::<NameTaken>() { Refusal::NameTaken(e) } else { Refusal::Zitadel(e) })
	}
}
