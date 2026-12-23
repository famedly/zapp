// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! From a self-issued token to a credential.

use std::sync::Arc;

use tracing::{info, warn};

use crate::domain::{
	claims::{VerifyError, parse_claims},
	grants::Grants,
	ports::{CredentialType, IssuerVerifier},
	provisioning::{NameTaken, Provisioned, Provisioner},
};

/// Why a token got no credential.
#[derive(Debug)]
pub enum Refusal {
	Verify(VerifyError),
	/// No grant matches this issuer.
	NotEntitled(String),
	/// This issuer's grant is for another subject.
	WrongSubject(String),
	NameTaken,
	Zitadel,
}

pub struct Issuance {
	pub grants: Grants,
	pub verifier: Box<dyn IssuerVerifier>,
	pub provisioner: Arc<Provisioner>,
}

impl Issuance {
	/// Exchanges a self-issued JWT, which proves ownership of its issuer URL,
	/// for a credential of a service account owning a project of the same name.
	pub async fn issue(
		&self,
		token: &str,
		credential_type: CredentialType,
	) -> Result<Provisioned, Refusal> {
		// Nothing is fetched from an issuer that could not be entitled.
		let claims = parse_claims(token).map_err(Refusal::Verify)?;
		let issuer = claims.issuer_url();
		let entitled =
			self.grants.resolve(&claims).ok_or_else(|| Refusal::NotEntitled(issuer.clone()))?;
		let grant = entitled.grant;

		self.verifier.verify(&claims, token).await.map_err(|e| {
			info!("verification of issuer {issuer} failed: {e}");
			Refusal::Verify(e)
		})?;
		// The account is named after the issuer alone: no fall-through.
		if grant.subject.is_some() && grant.subject != claims.subject {
			info!("subject {:?} of issuer {issuer} is not entitled", claims.subject);
			return Err(Refusal::WrongSubject(issuer));
		}

		// In a task of its own: a client that disconnects must not stop it
		// between two writes, past its cleanup.
		let provisioned = tokio::spawn({
			let (provisioner, issuer) = (self.provisioner.clone(), issuer.clone());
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
		.map_err(|e| {
			warn!("provisioning for issuer {issuer} failed: {e:#}");
			if e.is::<NameTaken>() { Refusal::NameTaken } else { Refusal::Zitadel }
		})?;

		info!(
			"issued {credential_type:?} for service account {} ({}) owning project {} in org {} with instance roles {:?} for issuer {issuer} (expires_at {})",
			provisioned.username,
			provisioned.user_id,
			provisioned.project_id,
			grant.org_id,
			grant.instance_roles,
			provisioned.expires_at
		);
		Ok(provisioned)
	}
}
