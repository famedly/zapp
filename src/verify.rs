// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::time::Duration;

use anyhow::Context as _;
use jsonwebtoken::{AlgorithmFamily, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
	config::VerificationConfig,
	policy::{is_valid_domain, is_valid_path},
};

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
	/// `policy::is_valid_path`).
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
	fn discovery_url(&self) -> String {
		format!("{}/.well-known/openid-configuration", self.issuer_url())
	}
}

/// Verifies domain ownership.
///
/// `{issuer}/.well-known/openid-configuration` is fetched from the token's
/// `iss`, and the token's signature is verified against the advertised
/// `jwks_uri` (suited for Kubernetes service account tokens whose issuer is
/// served publicly).
///
/// The trust anchor is the discovery fetch, which is pinned to the claimed
/// origin. The `jwks_uri` must be on that same origin too: this rejects
/// transitive trust in third-party infrastructure and keeps outbound
/// requests pinned to the claimed origin.
pub struct DomainVerifier {
	http: reqwest::Client,
	/// Audience every token must carry.
	audience: String,
}

#[derive(Deserialize)]
struct DiscoveryMetadata {
	issuer: String,
	jwks_uri: String,
}

/// Far above any real discovery document or key set, far below zapp's memory.
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

impl DomainVerifier {
	pub fn new(config: &VerificationConfig) -> anyhow::Result<Self> {
		let http = reqwest::Client::builder()
			.timeout(Duration::from_secs(config.timeout_secs))
			.redirect(reqwest::redirect::Policy::none())
			.build()?;
		Ok(Self { http, audience: config.audience.clone() })
	}

	/// Verifies `token`, whose unverified claims the caller already parsed.
	pub async fn verify(&self, issuer: &TokenClaims, token: &str) -> Result<(), VerifyError> {
		// Tokens minted for other services never reach the issuer.
		if !issuer.audiences.iter().any(|a| a == &self.audience) {
			return Err(VerifyError::AudienceMismatch {
				expected: self.audience.clone(),
				found: issuer.audiences.clone(),
			});
		}

		let discovery = |e: anyhow::Error| VerifyError::Discovery {
			domain: issuer.domain.clone(),
			reason: format!("{e:#}"),
		};
		let metadata: DiscoveryMetadata =
			self.get_json(&issuer.discovery_url()).await.map_err(discovery)?;

		// The discovery document must name the issuer we asked for; this
		// binds the key set to the token's iss claim.
		let found = metadata.issuer.trim_end_matches('/');
		// It may also name the normalized form of the token's iss (e.g.
		// without an explicitly spelled-out default port).
		if found != issuer.raw.trim_end_matches('/') && found != issuer.issuer_url() {
			return Err(VerifyError::IssuerMismatch {
				expected: issuer.raw.clone(),
				found: metadata.issuer,
			});
		}

		// Off-origin key servers can change hands apart from the domain.
		let on_origin = metadata.jwks_uri.parse().is_ok_and(|url: reqwest::Url| {
			url.scheme() == issuer.scheme
				&& url.host_str() == Some(issuer.domain.as_str())
				&& url.port() == issuer.port
		});
		if !on_origin {
			return Err(VerifyError::UntrustedJwksUri(metadata.jwks_uri));
		}
		let jwks: JwkSet = self.get_json(&metadata.jwks_uri).await.map_err(discovery)?;

		validate_with_jwks(&jwks, token, &self.audience, &issuer.raw)
	}

	/// Fetches a JSON document. Its size is limited: whoever runs an entitled
	/// host decides what it answers.
	async fn get_json<T: DeserializeOwned>(&self, url: &str) -> anyhow::Result<T> {
		let mut response = self.http.get(url).send().await?.error_for_status()?;
		let mut body = Vec::new();
		while let Some(chunk) = response.chunk().await? {
			body.extend_from_slice(&chunk);
			anyhow::ensure!(
				body.len() <= MAX_DOCUMENT_BYTES,
				"{url} answered more than {MAX_DOCUMENT_BYTES} bytes"
			);
		}
		serde_json::from_slice(&body).with_context(|| format!("parsing the answer of {url}"))
	}
}

/// Validates signature, validity period, audience and issuer of a token against
/// a JWK set. Pure so it can be tested without network access.
fn validate_with_jwks(
	jwks: &JwkSet,
	token: &str,
	audience: &str,
	issuer: &str,
) -> Result<(), VerifyError> {
	let header = jsonwebtoken::decode_header(token)
		.map_err(|e| VerifyError::MalformedToken(e.to_string()))?;

	// Asymmetric algorithms only; never HS* (the JWKS is public) or none.
	let algorithm = match header.alg.family() {
		AlgorithmFamily::Rsa | AlgorithmFamily::Ec | AlgorithmFamily::Ed => header.alg,
		other => {
			return Err(VerifyError::Jwt(format!("disallowed algorithm {other:?}")));
		}
	};

	let jwk = match &header.kid {
		Some(kid) => jwks.find(kid).ok_or(VerifyError::NoMatchingKey)?,
		// Without a kid we can only proceed unambiguously with a single key.
		None if jwks.keys.len() == 1 => &jwks.keys[0],
		None => return Err(VerifyError::NoMatchingKey),
	};
	let key =
		DecodingKey::from_jwk(jwk).map_err(|e| VerifyError::Jwt(format!("unusable JWK: {e}")))?;

	let mut validation = Validation::new(algorithm);
	validation.set_audience(&[audience]);
	validation.set_issuer(&[issuer]);
	validation.set_required_spec_claims(&["exp", "aud", "iss"]);
	validation.validate_nbf = true;

	jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation)
		.map_err(|e| VerifyError::Jwt(e.to_string()))?;
	Ok(())
}

/// Extracts issuer, audiences and subject from an (unverified) JWT payload.
/// Nothing here is trusted until [`DomainVerifier::verify`] succeeds.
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
	let url: reqwest::Url =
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

#[cfg(test)]
pub(crate) mod tests {
	use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
	use axum::{Json, Router, response::Redirect, routing::get};
	use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
	use jsonwebtoken::{Algorithm, EncodingKey, Header};
	use serde_json::{Value, json};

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

	// --- JWKS validation, with a keypair generated on demand ---

	const ISSUER: &str = "https://app.famedly.dev/k8s";
	const AUDIENCE: &str = "zapp";

	/// Generates a fresh P-256 keypair: (signing key, JWKS with the public
	/// key under kid "test").
	pub(crate) fn test_keypair() -> (EncodingKey, JwkSet) {
		let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
		let encoding_key = EncodingKey::from_ec_der(pair.to_pkcs8v1().unwrap().as_ref());

		// Uncompressed SEC1 point: 0x04, then x and y.
		let point = pair.public_key().as_ref();
		let jwks = serde_json::from_value(json!({
			"keys": [{
				"kty": "EC",
				"crv": "P-256",
				"alg": "ES256",
				"use": "sig",
				"kid": "test",
				"x": URL_SAFE_NO_PAD.encode(&point[1..33]),
				"y": URL_SAFE_NO_PAD.encode(&point[33..65]),
			}]
		}))
		.expect("valid JWKS");
		(encoding_key, jwks)
	}

	pub(crate) fn sign(key: &EncodingKey, kid: &str, claims: Value) -> String {
		let mut header = Header::new(Algorithm::ES256);
		header.kid = Some(kid.to_string());
		jsonwebtoken::encode(&header, &claims, key).expect("signing")
	}

	pub(crate) fn now() -> i64 {
		std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
	}

	#[test]
	fn jwks_accepts_valid_token() {
		let (key, jwks) = test_keypair();
		let token = sign(
			&key,
			"test",
			json!({
				"iss": ISSUER,
				"aud": [AUDIENCE],
				"sub": "system:serviceaccount:default:zapp-client",
				"exp": now() + 300,
			}),
		);
		validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER).expect("valid token");
	}

	#[test]
	fn jwks_rejects_wrong_audience() {
		let (key, jwks) = test_keypair();
		let token = sign(
			&key,
			"test",
			json!({"iss": ISSUER, "aud": ["something-else"], "exp": now() + 300}),
		);
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::Jwt(_))
		));
	}

	#[test]
	fn jwks_rejects_missing_audience() {
		let (key, jwks) = test_keypair();
		let token = sign(&key, "test", json!({"iss": ISSUER, "exp": now() + 300}));
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::Jwt(_))
		));
	}

	#[test]
	fn jwks_rejects_expired_token() {
		let (key, jwks) = test_keypair();
		let token =
			sign(&key, "test", json!({"iss": ISSUER, "aud": [AUDIENCE], "exp": now() - 300}));
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::Jwt(_))
		));
	}

	#[test]
	fn jwks_rejects_wrong_key() {
		let (key, _) = test_keypair();
		let (_, other_jwks) = test_keypair();
		let token =
			sign(&key, "test", json!({"iss": ISSUER, "aud": [AUDIENCE], "exp": now() + 300}));
		assert!(matches!(
			validate_with_jwks(&other_jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::Jwt(_))
		));
	}

	#[test]
	fn jwks_rejects_unknown_kid() {
		let (key, jwks) = test_keypair();
		let token =
			sign(&key, "unknown", json!({"iss": ISSUER, "aud": [AUDIENCE], "exp": now() + 300}));
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::NoMatchingKey)
		));
	}

	#[test]
	fn jwks_without_kid_needs_a_single_key() {
		let (key, mut jwks) = test_keypair();
		let claims = json!({"iss": ISSUER, "aud": [AUDIENCE], "exp": now() + 300});
		let token = jsonwebtoken::encode(&Header::new(Algorithm::ES256), &claims, &key).unwrap();
		validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER).expect("the only key");

		jwks.keys.extend(test_keypair().1.keys);
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::NoMatchingKey)
		));
	}

	#[test]
	fn jwks_rejects_missing_expiry_and_future_tokens() {
		let (key, jwks) = test_keypair();
		for claims in [
			json!({"iss": ISSUER, "aud": [AUDIENCE]}),
			json!({"iss": ISSUER, "aud": [AUDIENCE], "nbf": now() + 300, "exp": now() + 600}),
		] {
			let token = sign(&key, "test", claims);
			assert!(matches!(
				validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
				Err(VerifyError::Jwt(_))
			));
		}
	}

	#[test]
	fn jwks_rejects_symmetric_algorithm() {
		// Published in the JWKS, so anyone could sign with it.
		let secret = b"guessable";
		let jwks: JwkSet = serde_json::from_value(json!({
			"keys": [{"kty": "oct", "kid": "test", "k": URL_SAFE_NO_PAD.encode(secret)}]
		}))
		.unwrap();
		let mut header = Header::new(Algorithm::HS256);
		header.kid = Some("test".to_string());
		let token = jsonwebtoken::encode(
			&header,
			&json!({"iss": ISSUER, "aud": [AUDIENCE], "exp": now() + 300}),
			&EncodingKey::from_secret(secret).unwrap(),
		)
		.unwrap();
		assert!(matches!(
			validate_with_jwks(&jwks, &token, AUDIENCE, ISSUER),
			Err(VerifyError::Jwt(_))
		));
	}

	/// Serves `jwks` at "/jwks", a redirect to it at
	/// "/moved", an oversized document at "/endless", and the discovery
	/// document `discovery` makes from the issuer URL; returns that URL.
	pub(crate) async fn serve_issuer(
		jwks: &JwkSet,
		discovery: impl FnOnce(&str) -> Value,
	) -> String {
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let issuer = format!("http://{}", listener.local_addr().unwrap());
		let (discovery, jwks) = (discovery(&issuer), serde_json::to_value(jwks).unwrap());
		let router = Router::new()
			.route("/.well-known/openid-configuration", get(move || async move { Json(discovery) }))
			.route("/jwks", get(move || async move { Json(jwks) }))
			.route("/moved", get(|| async { Redirect::temporary("/jwks") }))
			.route("/endless", get(|| async { " ".repeat(MAX_DOCUMENT_BYTES + 1) }));
		tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
		issuer
	}

	/// The usual discovery document of `issuer`.
	pub(crate) fn discovery(issuer: &str) -> Value {
		json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")})
	}

	#[tokio::test]
	async fn verifies_against_the_issuers_discovery_and_jwks() {
		let verifier = DomainVerifier::new(&VerificationConfig {
			audience: AUDIENCE.to_string(),
			timeout_secs: 10,
		})
		.unwrap();
		let (key, jwks) = test_keypair();
		let verify = |issuer: String, audience: &str| {
			let token =
				sign(&key, "test", json!({"iss": issuer, "aud": [audience], "exp": now() + 300}));
			let verifier = &verifier;
			async move { verifier.verify(&parse_claims(&token).unwrap(), &token).await }
		};

		let issuer = serve_issuer(&jwks, discovery).await;
		verify(issuer.clone(), AUDIENCE).await.expect("valid token");
		assert!(matches!(
			verify(issuer, "other-zapp").await,
			Err(VerifyError::AudienceMismatch { .. })
		));

		let other_issuer = serve_issuer(
			&jwks,
			|issuer| json!({"issuer": "https://app.famedly.dev", "jwks_uri": format!("{issuer}/jwks")}),
		)
		.await;
		assert!(matches!(
			verify(other_issuer, AUDIENCE).await,
			Err(VerifyError::IssuerMismatch { .. })
		));

		// Nothing listens on port 1; the pin refuses before any request.
		let off_origin = serve_issuer(
			&jwks,
			|issuer| json!({"issuer": issuer, "jwks_uri": "http://127.0.0.1:1/jwks"}),
		)
		.await;
		assert!(matches!(
			verify(off_origin, AUDIENCE).await,
			Err(VerifyError::UntrustedJwksUri(_))
		));

		let no_jwks = serve_issuer(&jwks, |issuer| json!({"issuer": issuer})).await;
		let moved = |issuer: &str| json!({"issuer": issuer, "jwks_uri": format!("{issuer}/moved")});
		let endless =
			|issuer: &str| json!({"issuer": issuer, "jwks_uri": format!("{issuer}/endless")});
		for (issuer, expected) in [
			(no_jwks, "missing field `jwks_uri`"),
			(serve_issuer(&jwks, moved).await, "/moved"),
			(serve_issuer(&jwks, endless).await, "more than"),
			// The cause, not only that sending failed.
			("http://127.0.0.1:1".to_string(), "refused"),
		] {
			let Err(VerifyError::Discovery { reason, .. }) = verify(issuer, AUDIENCE).await else {
				panic!("expected a discovery error: {expected}");
			};
			assert!(reason.contains(expected), "{reason}");
		}
	}
}
