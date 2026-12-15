// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::time::Duration;

use crate::{config::GrantConfig, pattern::pattern_matches};

/// The entitlement resolved for an issuer: the Zitadel organisation in
/// which its service account and project live, and how long the issued
/// credential is valid.
#[derive(Debug, Clone, PartialEq)]
pub struct Entitlement {
	pub org_id: String,
	pub duration: Duration,
	/// Roles on the whole Zitadel instance, on top of owning the project.
	pub instance_roles: Vec<String>,
	/// The only `sub` the issuer's token may carry, if pinned.
	pub subject: Option<String>,
}

/// Matches issuers against the configured grants, in order.
pub struct StaticResolver {
	grants: Vec<GrantConfig>,
	default_duration: Duration,
}

impl StaticResolver {
	pub fn new(grants: Vec<GrantConfig>, default_duration: Duration) -> Self {
		Self { grants, default_duration }
	}

	/// The entitlement of the first grant matching the issuer, if any.
	pub fn resolve(
		&self,
		scheme: &str,
		domain: &str,
		port: Option<u16>,
		path: &str,
	) -> Option<Entitlement> {
		self.grants
			.iter()
			.find(|grant| pattern_matches(&grant.pattern, scheme, domain, port, path))
			.map(|grant| Entitlement {
				org_id: grant.org_id.clone(),
				duration: grant.duration.unwrap_or(self.default_duration),
				instance_roles: grant.instance_roles.clone(),
				subject: grant.subject.clone(),
			})
	}
}

/// Validates a DNS hostname: lowercase letters, digits and hyphens in
/// labels of at most 63 characters that neither start nor end with a
/// hyphen, at most 253 characters in total.
pub fn is_valid_domain(domain: &str) -> bool {
	if domain.is_empty() || domain.len() > 253 {
		return false;
	}
	domain.split('.').all(|label| {
		!label.is_empty()
			&& label.len() <= 63
			&& !label.starts_with('-')
			&& !label.ends_with('-')
			&& label.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
	})
}

/// Validates a normalized issuer path ("" for root, otherwise "/a/b").
/// Segments are non-empty and consist of lowercase alphanumerics, '-', '_'
/// and '.', but are not the relative segments "." or "..".
pub fn is_valid_path(path: &str) -> bool {
	if path.is_empty() {
		return true;
	}
	let Some(rest) = path.strip_prefix('/') else {
		return false;
	};
	rest.split('/').all(|segment| {
		!segment.is_empty()
			&& segment != "."
			&& segment != ".."
			&& segment.chars().all(|c| {
				c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.'
			})
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn first_matching_grant_decides() {
		let hour = Duration::from_secs(3600);
		let grant = |pattern: &str, org_id: &str| GrantConfig {
			pattern: pattern.to_string(),
			org_id: org_id.to_string(),
			duration: None,
			instance_roles: Vec::new(),
			subject: None,
		};
		let central = GrantConfig {
			duration: Some(hour),
			instance_roles: vec!["IAM_OWNER_VIEWER".to_string()],
			subject: Some("system:serviceaccount:ad:ad".to_string()),
			..grant("https://central.famedly.dev/k8s", "1")
		};
		let resolver =
			StaticResolver::new(vec![central, grant("https://**.famedly.dev/**", "2")], 24 * hour);
		let resolve = |domain: &str, path: &str| resolver.resolve("https", domain, None, path);

		assert_eq!(
			resolve("central.famedly.dev", "/k8s"),
			Some(Entitlement {
				org_id: "1".to_string(),
				duration: hour,
				instance_roles: vec!["IAM_OWNER_VIEWER".to_string()],
				subject: Some("system:serviceaccount:ad:ad".to_string()),
			})
		);
		assert_eq!(
			resolve("data.famedly.dev", "/k8s"),
			Some(Entitlement {
				org_id: "2".to_string(),
				duration: 24 * hour,
				instance_roles: Vec::new(),
				subject: None,
			})
		);
		assert_eq!(resolve("famedly.example", "/k8s"), None);
	}

	#[test]
	fn domain_validation() {
		assert!(is_valid_domain("a.famedly.dev"));
		assert!(is_valid_domain("a-b.famedly.dev"));
		assert!(is_valid_domain("localhost"));
		assert!(is_valid_domain("xn--mnchen-3ya.example.com"));
		assert!(is_valid_domain("127.0.0.1"));
		assert!(!is_valid_domain(""));
		assert!(!is_valid_domain("a..famedly.dev"));
		assert!(!is_valid_domain("-a.famedly.dev"));
		assert!(!is_valid_domain("a.famedly.dev/path"));
		assert!(!is_valid_domain("A.Famedly.Dev"));
		assert!(!is_valid_domain("a famedly.dev"));
	}

	#[test]
	fn path_validation() {
		assert!(is_valid_path(""));
		assert!(is_valid_path("/k8s"));
		assert!(is_valid_path("/k8s/c1"));
		assert!(is_valid_path("/k8s/cluster-1"));
		assert!(is_valid_path("/k8s_v1/v1.2"));
		assert!(!is_valid_path("k8s"));
		assert!(!is_valid_path("/k8s/"));
		assert!(!is_valid_path("//k8s"));
		assert!(!is_valid_path("/K8S"));
		assert!(!is_valid_path("/k8s/../c1"));
		assert!(!is_valid_path("/./c1"));
		assert!(!is_valid_path("/k8s c1"));
	}
}
