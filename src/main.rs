// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

mod config;
#[cfg(test)]
mod tests;

/// The rules: who gets what, and what becomes of it.
mod domain {
	pub mod claims;
	pub mod duration;
	pub mod gc;
	pub mod grants;
	pub mod issuance;
	pub mod pattern;
	pub mod ports;
	pub mod provisioning;
}

/// How zapp talks to the outside.
mod adapters {
	pub mod discovery;
	pub mod http;
	pub mod zitadel;

	pub fn http_client() -> reqwest::ClientBuilder {
		// Fails only when it is installed already.
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		reqwest::Client::builder()
	}
}

use std::sync::Arc;

use anyhow::Context;
use tokio::signal::unix::{SignalKind, signal};
use tracing::info;

use crate::{
	adapters::{
		discovery::DomainVerifier,
		http::{self, AppState},
		zitadel::ZitadelClient,
	},
	config::Config,
	domain::{gc, grants::Grants, issuance::Issuance, provisioning::Provisioner},
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
	tracing_subscriber::fmt().init();

	let config_path = std::env::args().nth(1).unwrap_or_else(|| "zapp.json".to_string());
	let config = Config::load(&config_path)?;

	let zitadel = ZitadelClient::new(&config.zitadel).await?;
	let provisioner = Arc::new(Provisioner::new(Box::new(zitadel)));

	if let Some(gc) = config.gc.clone() {
		let org_ids = config.grants.iter().map(|grant| grant.org_id.clone()).collect();
		info!(
			"garbage collection every {:?}: deactivate after {:?}, delete after {:?}",
			gc.interval, gc.soft, gc.hard
		);
		tokio::spawn(gc::run(gc, org_ids, provisioner.clone()));
	}

	let state = Arc::new(AppState {
		issuance: Issuance {
			grants: Grants {
				grants: config.grants,
				default_duration: config.zitadel.default_duration,
				account_prefix_https: config.zitadel.account_prefix_https,
				account_prefix_http: config.zitadel.account_prefix_http,
			},
			verifier: Box::new(DomainVerifier::new(&config.verification)?),
			provisioner,
		},
		zitadel_url: config.zitadel.url,
	});

	let listener = tokio::net::TcpListener::bind(&config.listen)
		.await
		.with_context(|| format!("binding to {}", config.listen))?;
	info!("{} listening on {}", http::SERVER_ID, config.listen);
	// As PID 1, zapp would otherwise ignore SIGTERM until the SIGKILL.
	let mut sigterm = signal(SignalKind::terminate()).context("handling SIGTERM")?;
	axum::serve(listener, http::router(state))
		.with_graceful_shutdown(async move {
			sigterm.recv().await;
		})
		.await?;
	Ok(())
}
