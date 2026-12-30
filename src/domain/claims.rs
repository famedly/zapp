// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The issuer a token names, and what of a token zapp reads before verifying
//! it.

use serde::Deserialize;
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
	#[error("malformed bearer token: {0}")]
	MalformedToken(String),
	#[error("token has no usable issuer claim")]
	MissingIssuer,
	#[error("issuer {0:?} is not an https:// or http:// URL with a valid domain")]
	InvalidIssuerDomain(String),
	#[error(
		"issuer {0:?} has an invalid path (segments must be lowercase alphanumerics, '-', '_' or '.'; no credentials/query/fragment)"
	)]
	InvalidIssuerPath(String),
	#[error("discovery on {domain} failed: {reason}")]
	Discovery { domain: String, reason: String },
	#[error("discovery document issuer {found:?} does not match token issuer {expected:?}")]
	IssuerMismatch { expected: String, found: String },
	#[error("jwks_uri {0:?} is not a URL on the issuer's origin")]
	UntrustedJwksUri(String),
	#[error("token audience {found:?} does not include the required audience {expected:?}")]
	AudienceMismatch { expected: String, found: Vec<String> },
	#[error("JWKS contains no key matching the token")]
	NoMatchingKey,
	#[error("token failed JWKS validation: {0}")]
	Jwt(String),
}

/// Claims parsed from an unverified token payload: the raw `iss` value,
/// the origin (scheme, domain, port) and normalized path extracted from
/// it, the audiences (`aud`) and the subject (`sub`).
#[derive(Debug, Clone)]
pub struct TokenClaims {
	pub raw: String,
	/// "https" or "http".
	pub scheme: String,
	pub domain: String,
	/// Non-default port, if any.
	pub port: Option<u16>,
	/// Normalized path: "" for root, otherwise "/a/b" (validated, see
	/// [`is_valid_path`]).
	pub path: String,
	pub audiences: Vec<String>,
	pub subject: Option<String>,
}

impl TokenClaims {
	/// The normalized issuer URL.
	pub fn issuer_url(&self) -> String {
		format!("{}://{}{}", self.scheme, self.host_port(), self.path)
	}

	/// Host with the non-default port appended, if any ("localhost:39231").
	pub fn host_port(&self) -> String {
		match self.port {
			Some(port) => format!("{}:{port}", self.domain),
			None => self.domain.clone(),
		}
	}

	/// Names the service account (and project) for this issuer:
	/// `<prefix><host>[:<port>][/<path>]`, i.e. the issuer URL with the
	/// `<scheme>://` replaced verbatim by the configured per-scheme prefix
	/// (no separator is inserted; include one in the prefix if wanted).
	/// https and http use distinct prefixes, which keeps the namespaces
	/// disjoint.
	pub fn account_name(&self, prefix: &str) -> String {
		format!("{prefix}{}{}", self.host_port(), self.path)
	}

	/// URL of the OpenID Connect discovery document for this issuer.
	pub fn discovery_url(&self) -> String {
		format!("{}/.well-known/openid-configuration", self.issuer_url())
	}
}

/// Extracts issuer, audiences and subject from an (unverified) JWT payload.
/// Nothing here is trusted until
/// [`crate::domain::ports::IssuerVerifier::verify`] succeeds.
pub fn parse_claims(token: &str) -> Result<TokenClaims, VerifyError> {
	#[derive(Deserialize)]
	struct RawClaims {
		iss: Option<String>,
		aud: Option<RawAudience>,
		sub: Option<String>,
	}

	/// RFC 7519: aud is either a single string or an array of strings.
	#[derive(Deserialize)]
	#[serde(untagged)]
	enum RawAudience {
		One(String),
		Many(Vec<String>),
	}

	let raw = jsonwebtoken::dangerous::insecure_decode::<RawClaims>(token)
		.map_err(|e| VerifyError::MalformedToken(e.to_string()))?
		.claims;

	let issuer = raw.iss.as_deref().ok_or(VerifyError::MissingIssuer)?;
	let audiences = match raw.aud {
		Some(RawAudience::One(aud)) => vec![aud],
		Some(RawAudience::Many(auds)) => auds,
		None => Vec::new(),
	};

	// The issuer must be a full https or plain-http URL; bare domains
	// are rejected (matching OpenID Connect, where iss is always a URL).
	let url: Url =
		issuer.parse().map_err(|_| VerifyError::InvalidIssuerDomain(issuer.to_string()))?;
	if url.scheme() != "https" && url.scheme() != "http" {
		return Err(VerifyError::InvalidIssuerDomain(issuer.to_string()));
	}
	// Credentials, queries and fragments have no place in an issuer.
	if !url.username().is_empty()
		|| url.password().is_some()
		|| url.query().is_some()
		|| url.fragment().is_some()
	{
		return Err(VerifyError::InvalidIssuerPath(issuer.to_string()));
	}
	let domain = url
		.host_str()
		.ok_or_else(|| VerifyError::InvalidIssuerDomain(issuer.to_string()))?
		.to_string();
	let path = url.path().trim_end_matches('/').to_string();
	if !is_valid_path(&path) {
		return Err(VerifyError::InvalidIssuerPath(issuer.to_string()));
	}
	let (scheme, port) = (url.scheme().to_string(), url.port());

	if !is_valid_domain(&domain) {
		return Err(VerifyError::InvalidIssuerDomain(issuer.to_string()));
	}
	Ok(TokenClaims {
		raw: issuer.to_string(),
		scheme,
		domain,
		port,
		path,
		audiences,
		subject: raw.sub,
	})
}

/// Validates a DNS hostname: lowercase letters, digits and hyphens in
/// labels of at most 63 characters that neither start nor end with a
/// hyphen, at most 253 characters in total.
fn is_valid_domain(domain: &str) -> bool {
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
fn is_valid_path(path: &str) -> bool {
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
	use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

	use super::*;

	fn jwt_with_payload(payload: &str) -> String {
		let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
		let body = URL_SAFE_NO_PAD.encode(payload);
		format!("{header}.{body}.signature")
	}

	#[test]
	fn rejects_bare_domain_issuer() {
		// The issuer must be a full URL, as in OpenID Connect.
		let token = jwt_with_payload(r#"{"iss":"app.famedly.dev"}"#);
		assert!(matches!(parse_claims(&token), Err(VerifyError::InvalidIssuerDomain(_))));
	}

	#[test]
	fn extracts_url_issuer() {
		let claims =
			parse_claims(&jwt_with_payload(r#"{"iss":"https://app.famedly.dev/auth"}"#)).unwrap();
		assert_eq!(claims.domain, "app.famedly.dev");
		assert_eq!(claims.path, "/auth");
		assert_eq!(claims.issuer_url(), "https://app.famedly.dev/auth");
	}

	#[test]
	fn rejects_invalid_issuer_paths() {
		for iss in [
			"https://app.famedly.dev/K8S",
			"https://app.famedly.dev/k8s?x=1",
			"https://app.famedly.dev/k8s#frag",
			"https://user@app.famedly.dev/k8s",
		] {
			let token = jwt_with_payload(&format!(r#"{{"iss":"{iss}"}}"#));
			assert!(
				matches!(parse_claims(&token), Err(VerifyError::InvalidIssuerPath(_))),
				"expected rejection of {iss}"
			);
		}
	}

	fn named(iss: &str, prefix: &str) -> String {
		parse_claims(&jwt_with_payload(&format!(r#"{{"iss":"{iss}"}}"#)))
			.unwrap()
			.account_name(prefix)
	}

	#[test]
	fn names_account_after_issuer() {
		assert_eq!(
			named("https://my-app.famedly.dev/k8s/c1", "zapp/"),
			"zapp/my-app.famedly.dev/k8s/c1"
		);
		assert_eq!(named("https://app.famedly.dev", "zapp/"), "zapp/app.famedly.dev");
		assert_eq!(named("https://app.famedly.dev/k8s/", "zapp/"), "zapp/app.famedly.dev/k8s");
		// The prefix is used verbatim: no separator is inserted.
		assert_eq!(named("https://app.famedly.dev/k8s", "zapp-"), "zapp-app.famedly.dev/k8s");
		// Non-default ports are kept; default ports are omitted even when
		// spelled out (the url crate normalizes them away at parse time).
		assert_eq!(
			named("http://localhost:39231/", "zapp-insecure/"),
			"zapp-insecure/localhost:39231"
		);
		assert_eq!(named("https://app.famedly.dev:443/k8s", "zapp/"), "zapp/app.famedly.dev/k8s");
		assert_eq!(
			named("https://app.famedly.dev:8443/k8s", "zapp/"),
			"zapp/app.famedly.dev:8443/k8s"
		);
	}

	#[test]
	fn extracts_http_url_issuer_with_port() {
		// Plain http is not rejected here; whether it is trusted is up to
		// the configured grant patterns.
		let claims =
			parse_claims(&jwt_with_payload(r#"{"iss":"http://localhost:39231/"}"#)).unwrap();
		assert_eq!(claims.scheme, "http");
		assert_eq!(claims.domain, "localhost");
		assert_eq!(claims.port, Some(39231));
		assert_eq!(claims.path, "");
		assert_eq!(claims.issuer_url(), "http://localhost:39231");
		assert_eq!(
			claims.discovery_url(),
			"http://localhost:39231/.well-known/openid-configuration"
		);
	}

	#[test]
	fn rejects_non_http_scheme_issuer() {
		let token = jwt_with_payload(r#"{"iss":"ftp://app.famedly.dev"}"#);
		assert!(matches!(parse_claims(&token), Err(VerifyError::InvalidIssuerDomain(_))));
	}

	#[test]
	fn rejects_missing_issuer() {
		let token = jwt_with_payload(r#"{"sub":"x"}"#);
		assert!(matches!(parse_claims(&token), Err(VerifyError::MissingIssuer)));
	}

	#[test]
	fn rejects_garbage() {
		assert!(matches!(parse_claims("not-a-jwt"), Err(VerifyError::MalformedToken(_))));
	}

	/// Anyone can send this. serde_json before 1.0.157 overflowed the stack on
	/// it, which ends the process (RUSTSEC-2026-0650).
	#[test]
	fn rejects_a_header_nested_without_end() {
		let mut nested = "1".to_string();
		for _ in 0..40 {
			let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
				.replace('\\', "\\u005c")
				.replace('"', "\\u0022");
			nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
		}
		let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"RS256","x":{nested}}}"#));
		let payload = URL_SAFE_NO_PAD.encode(r#"{"iss":"https://app.famedly.dev"}"#);
		let token = format!("{header}.{payload}.signature");
		assert!(matches!(parse_claims(&token), Err(VerifyError::MalformedToken(_))));
	}

	#[test]
	fn discovery_url_strips_trailing_slash() {
		let url_issuer =
			parse_claims(&jwt_with_payload(r#"{"iss":"https://app.famedly.dev/k8s/"}"#)).unwrap();
		assert_eq!(
			url_issuer.discovery_url(),
			"https://app.famedly.dev/k8s/.well-known/openid-configuration"
		);
		let root_issuer =
			parse_claims(&jwt_with_payload(r#"{"iss":"https://app.famedly.dev"}"#)).unwrap();
		assert_eq!(
			root_issuer.discovery_url(),
			"https://app.famedly.dev/.well-known/openid-configuration"
		);
	}

	#[test]
	fn parses_string_and_array_audiences() {
		let single =
			parse_claims(&jwt_with_payload(r#"{"iss":"https://app.famedly.dev","aud":"zapp"}"#))
				.unwrap();
		assert_eq!(single.audiences, vec!["zapp"]);

		let multiple = parse_claims(&jwt_with_payload(
			r#"{"iss":"https://app.famedly.dev","aud":["zapp","other"]}"#,
		))
		.unwrap();
		assert_eq!(multiple.audiences, vec!["zapp", "other"]);

		let missing =
			parse_claims(&jwt_with_payload(r#"{"iss":"https://app.famedly.dev"}"#)).unwrap();
		assert!(missing.audiences.is_empty());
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
