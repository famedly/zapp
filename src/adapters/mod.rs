// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How zapp talks to the outside.

pub mod discovery;
pub mod http;
pub mod zitadel;

pub fn http_client() -> reqwest::ClientBuilder {
	// Fails only when it is installed already.
	let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
	// Tokens are for the server they were made for.
	reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
}
