//! `veil-server` binary entry point.
//!
//! Wires PostgreSQL by default (`DATABASE_URL`) and requires the explicit
//! dev-only opt-in (`VEIL_ALLOW_IN_MEMORY=true`) for the in-memory backend,
//! refusing the in-memory backend when built without `debug_assertions`
//! (release/production profiles). All secret environment values are loaded
//! through the fail-closed [`veil_server::config::ServerConfig`] validation
//! into `Zeroizing` wrappers.

#![forbid(unsafe_code)]

use std::sync::Arc;

use veil_server::config::ServerConfig;
use veil_server::http::{build_router, AppState};
use veil_server::{
    in_memory_identity_session_pair, InMemoryDpopNonceStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryTotpStore, PostgresAccountIdentityStore, PostgresDpopNonceStore,
    PostgresIdentityStore, PostgresKeyVaultStore, PostgresSessionStore, PostgresTotpStore,
};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            // Typed error only: never surface connection strings, SQL text, or
            // secret values in process output.
            eprintln!("veil-server: startup failed (fail-closed)");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> veil_server::error::Result<()> {
    let config = ServerConfig::from_env()?;
    // Extract only the non-secret listen address; the config (which owns the
    // bearer token, connection string, and signer key) is dropped immediately
    // after the store/state are constructed so no secret value survives across
    // `TcpListener::bind` / `axum::serve`.
    let bind_addr = config.bind_addr.clone();
    let state = if let Some(database_url) = config.database_url.as_deref() {
        let store = PostgresKeyVaultStore::connect(database_url).await?;
        // Every auth store shares the SAME SQLx pool, so sessions, TOTP secrets,
        // and DPoP nonces are transactionally consistent with the account rows.
        let pool = store.pool().clone();
        let identity_store = PostgresIdentityStore::from_pool(pool.clone());
        let account_identity_store = PostgresAccountIdentityStore::from_pool(pool.clone());
        AppState::with_auth_stores(
            Arc::new(store),
            Arc::new(identity_store),
            Arc::new(account_identity_store),
            Arc::new(PostgresSessionStore::from_pool(pool.clone())),
            Arc::new(PostgresTotpStore::from_pool(pool.clone())),
            Arc::new(PostgresDpopNonceStore::from_pool(pool)),
            &config,
        )?
    } else if config.allow_in_memory {
        // Dev-only opt-in; `ServerConfig::from_env` already refused this in
        // non-debug builds. The identity, session, and TOTP stores share ONE
        // backing state (mirroring `AppState::new`) so a session can always
        // resolve its account + ACTIVE device row.
        let (account_identity_store, session_store) = in_memory_identity_session_pair();
        AppState::with_auth_stores(
            Arc::new(InMemoryKeyVaultStore::new()),
            Arc::new(InMemoryIdentityStore::new()),
            Arc::new(account_identity_store),
            Arc::new(session_store),
            Arc::new(InMemoryTotpStore::new()),
            Arc::new(InMemoryDpopNonceStore::new()),
            &config,
        )?
    } else {
        return Err(veil_server::error::ServerError::new(
            veil_server::error::ErrorCode::InvalidInput,
        ));
    };
    drop(config);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr.as_str())
        .await
        .map_err(|_| {
            veil_server::error::ServerError::new(veil_server::error::ErrorCode::Internal)
        })?;
    axum::serve(listener, app).await.map_err(|_| {
        veil_server::error::ServerError::new(veil_server::error::ErrorCode::Internal)
    })?;
    Ok(())
}
