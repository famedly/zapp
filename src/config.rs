// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{path::PathBuf, time::Duration};

use anyhow::Context;
use serde::Deserialize;
use url::Url;

use crate::domain::{
	duration,
	gc::GcConfig,
	grants::Grant,
	pattern::{pattern_matches, validate_pattern},
};

/// The organisation for grants without `org_id`: the chart knows it only from a
/// ConfigMap.
const ORG_ID_VARIABLE: &str = "ZAPP_ORG_ID";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
	/// Address to listen on, e.g. "0.0.0.0:8080".
	#[serde(default = "default_listen")]
	pub listen: String,
	pub zitadel: ZitadelConfig,
	#[serde(default)]
	pub verification: VerificationConfig,
	/// Garbage collection of service accounts whose issuer stopped
	/// renewing. Disabled when absent.
	pub gc: Option<GcConfig>,
	/// Statically configured issuer grants, matched in order.
	#[serde(default)]
	pub grants: Vec<Grant>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZitadelConfig {
	/// Base URL of the Zitadel instance, e.g. "https://auth.example.com".
	pub url: Url,
	/// Private key JSON of the service user zapp acts as; its roles:
	/// docs/configuration.md#running-it.
	pub key_file: PathBuf,
	/// Prefix for service account (and project) names of https issuers:
	/// "<prefix><host>[:<port>][/<path>]". Used verbatim, so include a
	/// trailing separator (e.g. "zapp/") if one is wanted.
	#[serde(default = "default_account_prefix")]
	pub account_prefix_https: String,
	/// The same for plain-http issuers; if unset, they are rejected.
	pub account_prefix_http: Option<String>,
	/// Default lifetime of the credential (personal access token or machine
	/// key) issued for a service account, e.g. "24h" or "30m".
	#[serde(default = "default_duration", deserialize_with = "duration::deserialize")]
	pub default_duration: Duration,
}

/// How self-issued tokens are verified: against the `jwks_uri` named by
/// `{issuer}/.well-known/openid-configuration`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationConfig {
	/// Audience every token must carry. Required and unique to this zapp
	/// instance (e.g. its public URL), so a token sent to one zapp cannot be
	/// replayed against another. Kubernetes: `kubectl create token <sa>
	/// --audience=<this>`.
	#[serde(default)]
	pub audience: String,
	/// Timeout in seconds for discovery and JWKS requests.
	#[serde(default = "default_timeout_secs")]
	pub timeout_secs: u64,
}

impl Default for VerificationConfig {
	fn default() -> Self {
		Self { audience: String::new(), timeout_secs: default_timeout_secs() }
	}
}

impl Config {
	pub fn load(path: &str) -> anyhow::Result<Self> {
		let raw =
			std::fs::read_to_string(path).with_context(|| format!("reading config {path}"))?;
		let config: Config =
			serde_json::from_str(&raw).with_context(|| format!("parsing {path}"))?;
		config.validated(&std::env::var(ORG_ID_VARIABLE).unwrap_or_default())
	}

	/// `org_id` is for the grants without one.
	fn validated(mut self, org_id: &str) -> anyhow::Result<Self> {
		if self.grants.is_empty() {
			anyhow::bail!("no grants configured; nothing could ever be issued");
		}
		// The Zitadel client resolves API paths relative to the base URL,
		// so it must denote a directory.
		if !self.zitadel.url.path().ends_with('/') {
			let path = format!("{}/", self.zitadel.url.path());
			self.zitadel.url.set_path(&path);
		}
		if self.zitadel.default_duration.is_zero() {
			anyhow::bail!("zitadel.default_duration must be positive");
		}
		if self.verification.audience.is_empty() {
			anyhow::bail!(
				"verification.audience is required: use a value unique to this zapp instance, e.g. its public URL"
			);
		}
		if self.verification.timeout_secs == 0 {
			anyhow::bail!("verification.timeout_secs must be positive");
		}
		if let Some(gc) = &self.gc {
			if gc.interval.is_zero() {
				anyhow::bail!("gc.interval must be positive");
			}
			if gc.hard < gc.soft {
				anyhow::bail!("gc.hard must not be shorter than gc.soft");
			}
			let longest_credential = self
				.grants
				.iter()
				.map(|grant| grant.duration.unwrap_or(self.zitadel.default_duration))
				.max()
				.unwrap_or_default();
			if gc.soft < longest_credential {
				anyhow::bail!(
					"gc.soft ({:?}) is shorter than the longest credential lifetime ({:?}): accounts would be deactivated while their credentials are still valid",
					gc.soft,
					longest_credential
				);
			}
		}
		for grant in self.grants.iter_mut().filter(|grant| grant.org_id.is_empty()) {
			grant.org_id = org_id.to_string();
		}
		for (index, grant) in self.grants.iter().enumerate() {
			if let Err(reason) = validate_pattern(&grant.pattern) {
				anyhow::bail!("invalid grant pattern {:?}: {reason}", grant.pattern);
			}
			// A "*://" scheme wildcard also matches plain-http issuers,
			// so it needs the same opt-in as an explicit http:// pattern.
			let allows_http =
				grant.pattern.starts_with("http://") || grant.pattern.starts_with("*://");
			if allows_http && self.zitadel.account_prefix_http.is_none() {
				anyhow::bail!(
					"grant pattern {:?} allows plain-http issuers, but zitadel.account_prefix_http is not set",
					grant.pattern
				);
			}
			if grant.org_id.is_empty() || !grant.org_id.chars().all(|c| c.is_ascii_digit()) {
				anyhow::bail!(
					"grant pattern {:?} has invalid org_id {:?}: Zitadel organisation IDs are numeric; without one, {ORG_ID_VARIABLE} counts",
					grant.pattern,
					grant.org_id
				);
			}
			if grant.duration.is_some_and(|duration| duration.is_zero()) {
				anyhow::bail!("grant pattern {:?}: duration must be positive", grant.pattern);
			}
			if grant.subject.as_deref() == Some("") {
				anyhow::bail!("grant pattern {:?}: subject must not be empty", grant.pattern);
			}
			if !grant.instance_roles.is_empty() {
				if grant.pattern.contains('*') || !grant.pattern.starts_with("https://") {
					anyhow::bail!(
						"grant pattern {:?} has instance_roles, which are only allowed for an exact https:// issuer without wildcards",
						grant.pattern
					);
				}
				if grant.subject.is_none() {
					anyhow::bail!(
						"grant pattern {:?} has instance_roles, so it needs a subject: otherwise every workload of the issuer gets them",
						grant.pattern
					);
				}
			}
			if grant.subject.is_some() && !grant.pattern.contains('*') {
				// The first match decides; an earlier one voids the pin.
				let issuer = Url::parse(&grant.pattern)
					.with_context(|| format!("grant pattern {:?}", grant.pattern))?;
				let (domain, port) = (issuer.host_str().unwrap_or_default(), issuer.port());
				let path = issuer.path().trim_end_matches('/');
				if let Some(earlier) = self.grants[..index].iter().find(|earlier| {
					pattern_matches(&earlier.pattern, issuer.scheme(), domain, port, path)
				}) {
					anyhow::bail!(
						"grant pattern {:?} has a subject, but the earlier grant pattern {:?} also matches its issuer and would be used instead; move it up",
						grant.pattern,
						earlier.pattern
					);
				}
			}
			if let Some(role) = grant.instance_roles.iter().find(|role| {
				role.is_empty() || !role.chars().all(|c| c.is_ascii_uppercase() || c == '_')
			}) {
				anyhow::bail!(
					"grant pattern {:?} has invalid instance role {role:?}: Zitadel roles look like IAM_OWNER_VIEWER",
					grant.pattern
				);
			}
		}
		validate_account_prefix(
			"zitadel.account_prefix_https",
			&self.zitadel.account_prefix_https,
		)?;
		if let Some(http_prefix) = &self.zitadel.account_prefix_http {
			validate_account_prefix("zitadel.account_prefix_http", http_prefix)?;
			let https_prefix = &self.zitadel.account_prefix_https;
			if http_prefix.starts_with(https_prefix.as_str())
				|| https_prefix.starts_with(http_prefix.as_str())
			{
				anyhow::bail!(
					"zitadel.account_prefix_http and zitadel.account_prefix_https must not start with one another: the prefix is the only place the issuer scheme is encoded in service account names"
				);
			}
		}
		Ok(self)
	}
}

/// Service account names are "<prefix><host>[:<port>][/<path>]". The
/// prefix must not contain '@' (Zitadel treats it as the login name
/// separator) or whitespace.
fn validate_account_prefix(key: &str, prefix: &str) -> anyhow::Result<()> {
	if prefix.is_empty() || prefix.contains('@') || prefix.chars().any(char::is_whitespace) {
		anyhow::bail!("{key} {prefix:?} must be non-empty and contain no '@' or whitespace");
	}
	Ok(())
}

fn default_listen() -> String {
	"127.0.0.1:8080".to_string()
}

fn default_account_prefix() -> String {
	"zapp/".to_string()
}

fn default_duration() -> Duration {
	Duration::from_secs(24 * 60 * 60)
}

fn default_timeout_secs() -> u64 {
	10
}

#[cfg(test)]
mod tests {
	use serde_json::{Value, json};

	use super::*;

	fn parse(config: Value) -> anyhow::Result<Config> {
		serde_json::from_value::<Config>(config)?.validated("")
	}

	fn minimal() -> Value {
		json!({
			"zitadel": {
				"url": "https://auth.example.com",
				"key_file": "/run/secrets/zapp-key.json",
			},
			"verification": { "audience": "https://zapp.example.com" },
			"grants": [
				{ "pattern": "https://trusted.example.com/k8s", "org_id": "123456789012345678" },
			],
		})
	}

	/// The minimal configuration with `value` at each JSON pointer; its parent
	/// must exist.
	fn with<const N: usize>(changes: [(&str, Value); N]) -> Value {
		let mut config = minimal();
		for (pointer, value) in changes {
			let (parent, key) = pointer.rsplit_once('/').unwrap();
			match config.pointer_mut(parent).unwrap() {
				Value::Array(items) => items.insert(key.parse().unwrap(), value),
				object => object[key] = value,
			}
		}
		config
	}

	const HTTP_PREFIX: (&str, &str) = ("/zitadel/account_prefix_http", "zapp-insecure/");

	#[test]
	fn accepts_minimal_config() {
		let config = parse(minimal()).expect("valid config");
		assert_eq!(config.listen, "127.0.0.1:8080");
		assert_eq!(config.zitadel.url.as_str(), "https://auth.example.com/");
		assert_eq!(config.zitadel.account_prefix_https, "zapp/");
		assert_eq!(config.zitadel.default_duration, Duration::from_secs(86_400));
		assert_eq!(config.verification.audience, "https://zapp.example.com");
		assert_eq!(config.grants[0].org_id, "123456789012345678");
		assert_eq!(config.grants[0].duration, None);
	}

	#[test]
	fn reads_durations() {
		let config = parse(with([
			("/zitadel/default_duration", json!("30m")),
			("/grants/0/duration", json!("12h")),
		]))
		.expect("valid config");
		assert_eq!(config.zitadel.default_duration, Duration::from_secs(30 * 60));
		assert_eq!(config.grants[0].duration, Some(Duration::from_secs(12 * 60 * 60)));

		for duration in [json!("0s"), json!("soon"), json!(3600), json!(null)] {
			assert!(parse(with([("/grants/0/duration", duration.clone())])).is_err(), "{duration}");
		}
	}

	#[test]
	fn normalizes_url_to_directory() {
		let config = parse(with([("/zitadel/url", json!("https://example.com/zitadel"))]))
			.expect("valid config");
		assert_eq!(config.zitadel.url.as_str(), "https://example.com/zitadel/");
	}

	#[test]
	fn rejects_non_numeric_org_id() {
		assert!(parse(with([("/grants/0/org_id", json!("my-org"))])).is_err());
	}

	#[test]
	fn grants_without_org_id_take_the_one_zapp_was_started_with() {
		let mut config = with([("/grants/1", json!({ "pattern": "https://other.example.com" }))]);
		let validated = |config: &Value, org_id: &str| {
			serde_json::from_value::<Config>(config.clone()).unwrap().validated(org_id)
		};
		let grants = validated(&config, "42").expect("valid config").grants;
		assert_eq!([&grants[0].org_id, &grants[1].org_id], ["123456789012345678", "42"]);

		config["grants"][0].as_object_mut().unwrap().remove("org_id");
		for org_id in ["", "my-org"] {
			let error = validated(&config, org_id).unwrap_err().to_string();
			assert!(error.contains("ZAPP_ORG_ID"), "{error}");
		}
	}

	#[test]
	fn http_grants_require_http_prefix() {
		let http = ("/grants/0/pattern", json!("http://trusted.example.com/k8s"));
		assert!(parse(with([http.clone()])).is_err());
		assert!(parse(with([http, (HTTP_PREFIX.0, json!(HTTP_PREFIX.1))])).is_ok());
	}

	#[test]
	fn prefixes_must_not_start_with_one_another() {
		let prefixes = |http: &str, https: &str| {
			parse(with([
				("/zitadel/account_prefix_http", json!(http)),
				("/zitadel/account_prefix_https", json!(https)),
			]))
		};
		assert!(prefixes("zapp/", "zapp/").is_err());
		// http://central.x and https://test-central.x would share a name.
		assert!(prefixes("zapp/test-", "zapp/").is_err());
		assert!(prefixes("zapp-", "zapp-s/").is_err());
		assert!(prefixes("zapp-insecure/", "zapp/").is_ok());
	}

	#[test]
	fn grants_are_required() {
		assert!(parse(with([("/grants", json!([]))])).is_err());
		let mut without = minimal();
		without.as_object_mut().unwrap().remove("grants");
		assert!(parse(without).is_err());
	}

	#[test]
	fn audience_is_required() {
		let error = parse(with([("/verification", json!({}))])).unwrap_err().to_string();
		assert!(error.contains("unique to this zapp instance"), "{error}");
	}

	#[test]
	fn rejects_zero_timeout() {
		assert!(parse(with([("/verification/timeout_secs", json!(0))])).is_err());
		assert!(parse(with([("/verification/timeout_secs", json!(1))])).is_ok());
	}

	#[test]
	fn rejects_unknown_keys() {
		for unknown in [
			"/garbage_collection",
			"/zitadel/prefix",
			"/verification/audiences",
			"/grants/0/lifetime",
		] {
			assert!(parse(with([(unknown, json!("x"))])).is_err(), "{unknown}");
		}
		let gc = json!({ "soft": "24h", "hard": "36h" });
		assert!(parse(with([("/gc", gc.clone())])).is_ok());
		assert!(parse(with([("/gc", gc), ("/gc/sotf", json!("1h"))])).is_err());
	}

	#[test]
	fn documented_example_is_valid() {
		let docs = include_str!("../docs/configuration.md");
		let example = docs.split("```json\n").nth(1).unwrap().split("```").next().unwrap();
		parse(serde_json::from_str(example).unwrap()).expect("example config is valid");
	}

	#[test]
	fn rejects_bad_prefixes() {
		for prefix in ["", "za pp", "za@pp"] {
			let config = with([("/zitadel/account_prefix_https", json!(prefix))]);
			assert!(parse(config).is_err(), "prefix {prefix:?} should be rejected");
		}
	}

	#[test]
	fn gc_thresholds() {
		let gc =
			|soft: &str, hard: &str| parse(with([("/gc", json!({ "soft": soft, "hard": hard }))]));
		let config = gc("24h", "36h").expect("valid config");
		let gc_config = config.gc.expect("gc configured");
		assert_eq!(gc_config.interval, Duration::from_secs(600));
		assert_eq!(gc_config.soft, Duration::from_secs(24 * 3600));
		assert_eq!(gc_config.hard, Duration::from_secs(36 * 3600));

		assert!(gc("36h", "24h").is_err(), "hard shorter than soft");
		assert!(gc("12h", "36h").is_err(), "soft shorter than default_duration");
		let zero_interval = json!({ "interval": "0s", "soft": "24h", "hard": "36h" });
		assert!(parse(with([("/gc", zero_interval)])).is_err());
		assert!(parse(minimal()).expect("valid config").gc.is_none());

		// Only lifetimes a grant actually hands out count.
		let short = with([
			("/grants/0/duration", json!("1h")),
			("/gc", json!({ "soft": "2h", "hard": "3h" })),
		]);
		assert!(parse(short).is_ok());
	}

	#[test]
	fn instance_roles_require_an_exact_https_issuer_and_subject() {
		let roles = ("/grants/0/instance_roles", json!(["IAM_OWNER_VIEWER"]));
		let subject = ("/grants/0/subject", json!("system:serviceaccount:ad:ad"));
		let config = parse(with([roles.clone(), subject.clone()])).expect("valid config");
		assert_eq!(config.grants[0].instance_roles, ["IAM_OWNER_VIEWER"]);
		assert_eq!(config.grants[0].subject.as_deref(), Some("system:serviceaccount:ad:ad"));
		assert!(parse(minimal()).expect("valid config").grants[0].instance_roles.is_empty());

		for pattern in ["https://*.example.com/k8s", "http://trusted.example.com/k8s"] {
			let config = with([
				("/grants/0/pattern", json!(pattern)),
				(HTTP_PREFIX.0, json!(HTTP_PREFIX.1)),
				roles.clone(),
				subject.clone(),
			]);
			let error = parse(config).unwrap_err().to_string();
			assert!(error.contains("only allowed for an exact https:// issuer"), "{error}");
		}
		assert!(parse(with([roles])).is_err(), "instance roles without subject");
		assert!(parse(with([("/grants/0/subject", json!(""))])).is_err(), "empty subject");
		for role in ["", "iam_owner", "IAM OWNER"] {
			let config = with([("/grants/0/instance_roles", json!([role])), subject.clone()]);
			assert!(parse(config).is_err(), "role {role:?} should be rejected");
		}
	}

	#[test]
	fn grant_with_subject_must_not_be_shadowed() {
		let wildcard = json!({ "pattern": "https://**.example.com/**", "org_id": "1" });
		for roles in [json!([]), json!(["IAM_OWNER_VIEWER"])] {
			let at = |index: &str| {
				parse(with([
					("/grants/0/instance_roles", roles.clone()),
					("/grants/0/subject", json!("system:serviceaccount:ad:ad")),
					(index, wildcard.clone()),
				]))
			};
			assert!(at("/grants/1").is_ok());
			assert!(at("/grants/0").is_err());
		}
	}

	#[test]
	fn rejects_partial_or_invalid_patterns() {
		for pattern in ["trusted.example.com", "https://a**.example.com"] {
			assert!(parse(with([("/grants/0/pattern", json!(pattern))])).is_err(), "{pattern}");
		}
	}
}
