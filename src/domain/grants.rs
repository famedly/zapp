// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which issuers are entitled to what.

use std::time::Duration;

use serde::Deserialize;

use crate::domain::{claims::TokenClaims, duration, pattern::pattern_matches};

/// A statically configured grant: issuers matching `pattern` are entitled to
/// a service account and project in the given Zitadel organisation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
	/// Issuer pattern, e.g. "https://*.famedly.dev/**"; grammar in [`pattern_matches`].
	///
	/// An "http://" (or "*://") pattern entitles plain-http issuers, whose
	/// ownership proof can be spoofed on the network; only use it for local
	/// testing.
	pub pattern: String,
	/// ID of the Zitadel organisation in which the service account and
	/// project for matching issuers are created. If left out, the one zapp was
	/// started with.
	#[serde(default)]
	pub org_id: String,
	/// Credential lifetime, e.g. "12h"; falls back to
	/// `zitadel.default_duration` when unset.
	#[serde(default, deserialize_with = "duration::optional")]
	pub duration: Option<Duration>,
	/// Roles the service account additionally holds on the whole Zitadel
	/// instance, e.g. `["IAM_OWNER_VIEWER"]` for a client that must read
	/// users across all organisations. Empty by default: the account only
	/// owns its project. Since these reach across every organisation, they
	/// are only allowed for an exact https issuer with a `subject`, and
	/// zapp's own service user then needs `IAM_OWNER`.
	#[serde(default)]
	pub instance_roles: Vec<String>,
	/// The only `sub` the issuer's token may carry, e.g.
	/// "system:serviceaccount:ad:account-discovery". Without it, every
	/// workload the issuer signs tokens for gets this grant's account.
	pub subject: Option<String>,
}

/// The configured grants, matched in order, and what applies to all of them.
pub struct Grants {
	pub grants: Vec<Grant>,
	pub default_duration: Duration,
	/// Service account name prefix for https issuers.
	pub account_prefix_https: String,
	/// The same for plain-http issuers; `None` rejects them.
	pub account_prefix_http: Option<String>,
}

/// What an issuer is entitled to.
pub struct Entitlement<'a> {
	pub grant: &'a Grant,
	/// Name of the service account and project.
	pub account_name: String,
	/// How long a credential is valid.
	pub duration: Duration,
}

impl Grants {
	/// The first grant matching the issuer decides.
	pub fn resolve(&self, claims: &TokenClaims) -> Option<Entitlement<'_>> {
		let prefix = match claims.scheme.as_str() {
			"https" => &self.account_prefix_https,
			"http" => self.account_prefix_http.as_ref()?,
			_ => return None,
		};
		let grant = self.grants.iter().find(|grant| {
			pattern_matches(
				&grant.pattern,
				&claims.scheme,
				&claims.domain,
				claims.port,
				&claims.path,
			)
		})?;
		Some(Entitlement {
			grant,
			account_name: claims.account_name(prefix),
			duration: grant.duration.unwrap_or(self.default_duration),
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn grant(pattern: &str, org_id: &str) -> Grant {
		Grant {
			pattern: pattern.to_string(),
			org_id: org_id.to_string(),
			duration: None,
			instance_roles: Vec::new(),
			subject: None,
		}
	}

	fn grants(grants: Vec<Grant>, account_prefix_http: Option<&str>) -> Grants {
		Grants {
			grants,
			default_duration: Duration::from_secs(24 * 3600),
			account_prefix_https: "zapp/".to_string(),
			account_prefix_http: account_prefix_http.map(str::to_string),
		}
	}

	fn issuer(scheme: &str, domain: &str) -> TokenClaims {
		TokenClaims {
			raw: String::new(),
			scheme: scheme.to_string(),
			domain: domain.to_string(),
			port: None,
			path: "/k8s".to_string(),
			audiences: Vec::new(),
			subject: None,
		}
	}

	#[test]
	fn first_matching_grant_decides() {
		let hour = Duration::from_secs(3600);
		let central = Grant {
			duration: Some(hour),
			instance_roles: vec!["IAM_OWNER_VIEWER".to_string()],
			subject: Some("system:serviceaccount:ad:ad".to_string()),
			..grant("https://central.famedly.dev/k8s", "1")
		};
		let grants = grants(vec![central, grant("https://**.famedly.dev/**", "2")], None);

		let central = issuer("https", "central.famedly.dev");
		let Entitlement { grant, duration, .. } = grants.resolve(&central).unwrap();
		assert_eq!((grant.org_id.as_str(), duration), ("1", hour));
		assert_eq!(grant.instance_roles, ["IAM_OWNER_VIEWER"]);
		assert_eq!(grant.subject.as_deref(), Some("system:serviceaccount:ad:ad"));
		let data = issuer("https", "data.famedly.dev");
		let Entitlement { grant, duration, .. } = grants.resolve(&data).unwrap();
		assert_eq!((grant.org_id.as_str(), duration), ("2", 24 * hour));
		assert!(grants.resolve(&issuer("https", "famedly.example")).is_none());
	}

	#[test]
	fn account_prefix_follows_the_scheme() {
		let any = || vec![grant("*://**/**", "1")];
		let name = |grants: &Grants, scheme: &str| {
			grants.resolve(&issuer(scheme, "a.example")).map(|entitled| entitled.account_name)
		};
		let both = grants(any(), Some("zapp-insecure/"));
		assert_eq!(name(&both, "https").as_deref(), Some("zapp/a.example/k8s"));
		assert_eq!(name(&both, "http").as_deref(), Some("zapp-insecure/a.example/k8s"));
		assert_eq!(name(&grants(any(), None), "http"), None);
	}
}
