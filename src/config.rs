// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{path::PathBuf, time::Duration};

use anyhow::Context;
use serde::Deserialize;
use url::Url;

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
	#[serde(default)]
	pub gc: Option<GcConfig>,
	/// Statically configured issuer grants, matched in order.
	#[serde(default)]
	pub grants: Vec<GrantConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZitadelConfig {
	/// Base URL of the Zitadel instance, e.g. "https://auth.example.com".
	pub url: Url,
	/// Path to the private key JSON of the Zitadel service user zapp acts
	/// as (Zitadel console: service user → Keys → New → JSON). The service
	/// user must be allowed to manage users, projects and project members
	/// in every organisation named by a grant (IAM_OWNER, or ORG_OWNER on
	/// each of them).
	pub key_file: PathBuf,
	/// Prefix for service account (and project) names of https issuers:
	/// "<prefix><host>[:<port>][/<path>]". Used verbatim, so include a
	/// trailing separator (e.g. "zapp/") if one is wanted.
	#[serde(default = "default_account_prefix")]
	pub account_prefix_https: String,
	/// Prefix for service account names of plain-http issuers. Optional: if
	/// unset, http issuers are rejected outright. Neither prefix may start
	/// with the other, since the prefix is the only place the scheme is
	/// encoded in the service account name.
	#[serde(default)]
	pub account_prefix_http: Option<String>,
	/// Default lifetime of the credential (personal access token or machine
	/// key) issued for a service account, e.g. "24h" or "30m".
	#[serde(default = "default_duration", with = "humantime_serde")]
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

/// Garbage collection thresholds. An account's age is the time since its
/// newest personal access token or machine key was created (or since the
/// account was created, if it has none).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcConfig {
	/// How often to run a collection pass, e.g. "10m".
	#[serde(default = "default_gc_interval", with = "humantime_serde")]
	pub interval: Duration,
	/// Age after which a service account and its projects are deactivated,
	/// e.g. "24h". A renewal reactivates them.
	#[serde(with = "humantime_serde")]
	pub soft: Duration,
	/// Age after which a service account's projects and then the account
	/// itself are deleted, e.g. "36h". Must not be shorter than `soft`.
	#[serde(with = "humantime_serde")]
	pub hard: Duration,
}

/// A statically configured grant: issuers matching `pattern` are entitled to
/// a service account and project in the given Zitadel organisation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConfig {
	/// Issuer pattern, e.g. "https://*.famedly.dev/**"; grammar in [`crate::pattern::pattern_matches`].
	///
	/// An "http://" (or "*://") pattern entitles plain-http issuers, whose
	/// ownership proof can be spoofed on the network; only use it for local
	/// testing.
	pub pattern: String,
	/// ID of the Zitadel organisation in which the service account and
	/// project for matching issuers are created.
	pub org_id: String,
	/// Credential lifetime, e.g. "12h"; falls back to
	/// `zitadel.default_duration` when unset.
	#[serde(default, with = "humantime_serde::option")]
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
	#[serde(default)]
	pub subject: Option<String>,
}

impl Config {
	pub fn load(path: &str) -> anyhow::Result<Self> {
		let raw =
			std::fs::read_to_string(path).with_context(|| format!("reading config {path}"))?;
		let config: Config = toml::from_str(&raw).with_context(|| format!("parsing {path}"))?;
		config.validated()
	}

	fn validated(mut self) -> anyhow::Result<Self> {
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
			if gc.interval.is_zero() || gc.soft.is_zero() || gc.hard.is_zero() {
				anyhow::bail!("gc.interval, gc.soft and gc.hard must be positive");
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
					"gc.soft ({}) is shorter than the longest credential lifetime ({}): accounts would be deactivated while their credentials are still valid",
					humantime::format_duration(gc.soft),
					humantime::format_duration(longest_credential)
				);
			}
		}
		for (index, grant) in self.grants.iter().enumerate() {
			if !grant.pattern.starts_with("https://")
				&& !grant.pattern.starts_with("http://")
				&& !grant.pattern.starts_with("*://")
			{
				anyhow::bail!(
					"grant pattern {:?} must be a full issuer pattern starting with https:// (or http:// for local testing, or *:// for any scheme)",
					grant.pattern
				);
			}
			if let Err(reason) = crate::pattern::validate_pattern(&grant.pattern) {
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
					"grant pattern {:?} has invalid org_id {:?}: Zitadel organisation IDs are numeric",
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
				// The first match decides; an earlier one voids the pin.
				let issuer = Url::parse(&grant.pattern)
					.with_context(|| format!("grant pattern {:?}", grant.pattern))?;
				let (domain, port) = (issuer.host_str().unwrap_or_default(), issuer.port());
				let path = issuer.path().trim_end_matches('/');
				if let Some(earlier) = self.grants[..index].iter().find(|earlier| {
					crate::pattern::pattern_matches(&earlier.pattern, "https", domain, port, path)
				}) {
					anyhow::bail!(
						"grant pattern {:?} has instance_roles, but the earlier grant pattern {:?} also matches its issuer and would be used instead; move it up",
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

fn default_gc_interval() -> Duration {
	Duration::from_secs(10 * 60)
}

fn default_timeout_secs() -> u64 {
	10
}

#[cfg(test)]
mod tests {
	use super::*;

	fn parse(toml: &str) -> anyhow::Result<Config> {
		toml::from_str::<Config>(toml).map_err(anyhow::Error::from)?.validated()
	}

	const MINIMAL: &str = r#"
[zitadel]
url = "https://auth.example.com"
key_file = "/run/secrets/zapp-key.json"

[verification]
audience = "https://zapp.example.com"

[[grants]]
pattern = "https://trusted.example.com/k8s"
org_id = "123456789012345678"
"#;

	/// MINIMAL with `key = value` added to its [zitadel] section.
	fn with_zitadel(key_value: &str) -> String {
		MINIMAL.replace(
			"key_file = \"/run/secrets/zapp-key.json\"",
			&format!("key_file = \"/run/secrets/zapp-key.json\"\n{key_value}"),
		)
	}

	#[test]
	fn accepts_minimal_config() {
		let config = parse(MINIMAL).expect("valid config");
		assert_eq!(config.listen, "127.0.0.1:8080");
		assert_eq!(config.zitadel.url.as_str(), "https://auth.example.com/");
		assert_eq!(config.zitadel.account_prefix_https, "zapp/");
		assert_eq!(config.zitadel.default_duration, Duration::from_secs(86_400));
		assert_eq!(config.verification.audience, "https://zapp.example.com");
		assert_eq!(config.grants[0].org_id, "123456789012345678");
		assert_eq!(config.grants[0].duration, None);
	}

	#[test]
	fn parses_humantime_durations() {
		let toml = MINIMAL.replace(
			"key_file = \"/run/secrets/zapp-key.json\"",
			"key_file = \"/run/secrets/zapp-key.json\"\ndefault_duration = \"30m\"",
		) + "duration = \"12h\"\n";
		let config = parse(&toml).expect("valid config");
		assert_eq!(config.zitadel.default_duration, Duration::from_secs(30 * 60));
		assert_eq!(config.grants[0].duration, Some(Duration::from_secs(12 * 60 * 60)));

		assert!(parse(&(MINIMAL.to_string() + "duration = \"0s\"\n")).is_err());
	}

	#[test]
	fn normalizes_url_to_directory() {
		let toml = MINIMAL.replace("https://auth.example.com", "https://example.com/zitadel");
		let config = parse(&toml).expect("valid config");
		assert_eq!(config.zitadel.url.as_str(), "https://example.com/zitadel/");
	}

	#[test]
	fn rejects_non_numeric_org_id() {
		let toml = MINIMAL.replace("123456789012345678", "my-org");
		assert!(parse(&toml).is_err());
	}

	#[test]
	fn http_grants_require_http_prefix() {
		let without_prefix = MINIMAL.replace("https://trusted", "http://trusted");
		assert!(parse(&without_prefix).is_err());
		let with_prefix = without_prefix.replace(
			"key_file = \"/run/secrets/zapp-key.json\"",
			"key_file = \"/run/secrets/zapp-key.json\"\naccount_prefix_http = \"zapp-insecure/\"",
		);
		assert!(parse(&with_prefix).is_ok());
	}

	#[test]
	fn prefixes_must_not_start_with_one_another() {
		assert!(parse(&with_zitadel("account_prefix_http = \"zapp/\"")).is_err());
		// http://central.x and https://test-central.x would share a name.
		assert!(parse(&with_zitadel("account_prefix_http = \"zapp/test-\"")).is_err());
		let reversed = "account_prefix_http = \"zapp-\"\naccount_prefix_https = \"zapp-s/\"";
		assert!(parse(&with_zitadel(reversed)).is_err());
		assert!(parse(&with_zitadel("account_prefix_http = \"zapp-insecure/\"")).is_ok());
	}

	#[test]
	fn audience_is_required() {
		let without = MINIMAL.replace("audience = \"https://zapp.example.com\"", "");
		let error = parse(&without).unwrap_err().to_string();
		assert!(error.contains("unique to this zapp instance"), "{error}");
	}

	#[test]
	fn rejects_zero_timeout() {
		let toml = MINIMAL.replace(
			"audience = \"https://zapp.example.com\"",
			"audience = \"https://zapp.example.com\"\ntimeout_secs = 0",
		);
		assert!(parse(&toml).is_err());
		assert!(parse(&toml.replace("timeout_secs = 0", "timeout_secs = 1")).is_ok());
	}

	#[test]
	fn rejects_unknown_keys() {
		for (known, unknown) in [
			("[verification]", "[garbage_collection]\n[verification]"),
			("key_file =", "acount_prefix = \"x/\"\nkey_file ="),
			("audience =", "audiance = \"x\"\naudience ="),
			("org_id =", "durration = \"1h\"\norg_id ="),
		] {
			assert!(parse(&MINIMAL.replace(known, unknown)).is_err(), "{unknown}");
		}
		let gc = format!("{MINIMAL}\n[gc]\nsoft = \"24h\"\nhard = \"36h\"\n");
		assert!(parse(&gc).is_ok());
		assert!(parse(&format!("{gc}sotf = \"1h\"\n")).is_err());
	}

	#[test]
	fn example_config_is_valid() {
		parse(include_str!("../zapp.example.toml")).expect("example config is valid");
	}

	#[test]
	fn rejects_bad_prefixes() {
		for prefix in ["", "za pp", "za@pp"] {
			let toml = MINIMAL.replace(
				"key_file = \"/run/secrets/zapp-key.json\"",
				&format!(
					"key_file = \"/run/secrets/zapp-key.json\"\naccount_prefix_https = \"{prefix}\""
				),
			);
			assert!(parse(&toml).is_err(), "prefix {prefix:?} should be rejected");
		}
	}

	#[test]
	fn gc_thresholds() {
		let gc = |soft: &str, hard: &str| {
			parse(&format!("{MINIMAL}\n[gc]\nsoft = \"{soft}\"\nhard = \"{hard}\"\n"))
		};
		let config = gc("24h", "36h").expect("valid config");
		let gc_config = config.gc.expect("gc configured");
		assert_eq!(gc_config.interval, Duration::from_secs(600));
		assert_eq!(gc_config.soft, Duration::from_secs(24 * 3600));
		assert_eq!(gc_config.hard, Duration::from_secs(36 * 3600));

		assert!(gc("36h", "24h").is_err(), "hard shorter than soft");
		assert!(gc("12h", "36h").is_err(), "soft shorter than default_duration");
		assert!(gc("0s", "36h").is_err());
		assert!(parse(MINIMAL).expect("valid config").gc.is_none());

		// Only lifetimes a grant actually hands out count.
		let short = format!("{MINIMAL}duration = \"1h\"\n\n[gc]\nsoft = \"2h\"\nhard = \"3h\"\n");
		assert!(parse(&short).is_ok());
	}

	#[test]
	fn instance_roles_require_an_exact_https_issuer_and_subject() {
		const ROLES: &str =
			"instance_roles = [\"IAM_OWNER_VIEWER\"]\nsubject = \"system:serviceaccount:ad:ad\"\n";
		let config = parse(&(MINIMAL.to_string() + ROLES)).expect("valid config");
		assert_eq!(config.grants[0].instance_roles, ["IAM_OWNER_VIEWER"]);
		assert_eq!(config.grants[0].subject.as_deref(), Some("system:serviceaccount:ad:ad"));
		assert!(parse(MINIMAL).expect("valid config").grants[0].instance_roles.is_empty());

		let wildcard =
			MINIMAL.replace("https://trusted.example.com/k8s", "https://*.example.com/k8s") + ROLES;
		assert!(parse(&wildcard).is_err(), "wildcard pattern with instance roles");
		let http = with_zitadel("account_prefix_http = \"zapp-insecure/\"")
			.replace("https://trusted", "http://trusted")
			+ ROLES;
		assert!(parse(&http).is_err(), "http pattern with instance roles");
		let unpinned = MINIMAL.to_string() + "instance_roles = [\"IAM_OWNER_VIEWER\"]\n";
		assert!(parse(&unpinned).is_err(), "instance roles without subject");
		assert!(parse(&(MINIMAL.to_string() + "subject = \"\"\n")).is_err(), "empty subject");
		for role in ["", "iam_owner", "IAM OWNER"] {
			let toml =
				MINIMAL.to_string() + &format!("instance_roles = [\"{role}\"]\nsubject = \"s\"\n");
			assert!(parse(&toml).is_err(), "role {role:?} should be rejected");
		}
	}

	#[test]
	fn instance_roles_grant_must_not_be_shadowed() {
		const WILDCARD: &str =
			"\n[[grants]]\npattern = \"https://**.example.com/**\"\norg_id = \"1\"\n";
		let pinned = MINIMAL.to_string()
			+ "instance_roles = [\"IAM_OWNER_VIEWER\"]\nsubject = \"system:serviceaccount:ad:ad\"\n";
		assert!(parse(&(pinned.clone() + WILDCARD)).is_ok());
		let (head, grant) = pinned.split_at(pinned.find("[[grants]]").unwrap());
		assert!(parse(&format!("{head}{WILDCARD}\n{grant}")).is_err());
	}

	#[test]
	fn rejects_partial_or_invalid_patterns() {
		let bare = MINIMAL.replace("https://trusted.example.com/k8s", "trusted.example.com");
		assert!(parse(&bare).is_err());
		let invalid = MINIMAL.replace("https://trusted.example.com/k8s", "https://a**.example.com");
		assert!(parse(&invalid).is_err());
	}
}
