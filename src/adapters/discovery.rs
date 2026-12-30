// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Asks an issuer for its keys and checks a token against them.

use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use jsonwebtoken::{AlgorithmFamily, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
	adapters::http_client,
	config::VerificationConfig,
	domain::{
		claims::{TokenClaims, VerifyError},
		ports::IssuerVerifier,
	},
};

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
		let http = http_client()
			.timeout(Duration::from_secs(config.timeout_secs))
			.redirect(reqwest::redirect::Policy::none())
			.build()?;
		Ok(Self { http, audience: config.audience.clone() })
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

#[async_trait]
impl IssuerVerifier for DomainVerifier {
	async fn verify(&self, issuer: &TokenClaims, token: &str) -> Result<(), VerifyError> {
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

#[cfg(test)]
pub(crate) mod tests {
	use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
	use axum::{Json, Router, response::Redirect, routing::get};
	use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
	use jsonwebtoken::{Algorithm, EncodingKey, Header};
	use serde_json::{Value, json};

	use super::*;
	use crate::domain::claims::parse_claims;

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
