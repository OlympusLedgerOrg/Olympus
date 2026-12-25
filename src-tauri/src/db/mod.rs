// SPDX-License-Identifier: Apache-2.0

mod embedded;
mod external;
mod process_identity;

// Consumed only by the bin target (`window_events.rs`), which re-includes
// this module tree — unused on the lib target by construction.
#[allow(unused_imports)]
pub(crate) use embedded::confirm_and_disarm_embedded_postgres_reaper;
pub use embedded::{
    init_embedded, open_existing_embedded, open_or_attach_embedded, pg_port, reap_embedded_pg,
    EmbeddedAccess, EmbeddedDb,
};
pub use external::{attach_external, connect_external};

pub(crate) const MIGRATION_DATABASE_URL_ENV: &str = "OLYMPUS_DATABASE_MIGRATION_URL";

pub(crate) const DEV_ALLOW_SINGLE_DATABASE_URL_ENV: &str = "OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL";

pub(crate) const PGOPTIONS_ENV: &str = "PGOPTIONS";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("pg_embed error: {0}")]
    PgEmbed(#[from] pg_embed::pg_errors::Error),
    #[error("sqlx error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("embedded database credential file is invalid: {0}")]
    InvalidCredential(String),
    #[error("embedded database credential recovery failed: {0}")]
    CredentialRecovery(String),
    #[error("external database configuration error for {variable}: {reason}")]
    ExternalConfiguration {
        variable: &'static str,
        reason: &'static str,
    },
    #[error("another Olympus process already owns the embedded database: {0}")]
    InstanceLocked(String),
    #[error("refused unsafe embedded PostgreSQL cleanup: {0}")]
    UnsafeProcessCleanup(String),
    #[error("{0} holds no initialised PostgreSQL cluster")]
    NoExistingCluster(String),
    #[error("refused to attach to the node's database: {0}")]
    AttachRefused(String),
}

/// Refuse a database whose applied migrations are not exactly this binary's.
/// An operator command attached to a running node never migrates it, so a
/// mismatch means the tool and the node come from different releases.
async fn require_current_schema(pool: &sqlx::PgPool) -> Result<(), DbError> {
    let applied: Vec<(i64, bool, Vec<u8>)> =
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?;
    let expected: Vec<(i64, bool, Vec<u8>)> = sqlx::migrate!("../migrations")
        .iter()
        .map(|m| (m.version, true, m.checksum.to_vec()))
        .collect();
    if applied != expected {
        return Err(DbError::AttachRefused(
            "its schema is not this tool's; use the olympus-trust built with the node".to_owned(),
        ));
    }
    Ok(())
}

/// Return an operator-facing database failure description that cannot contain a
/// connection URL, password, credential-file value, SQL statement, or
/// server-supplied diagnostic.
pub(crate) fn operator_safe_error(error: &DbError) -> String {
    match error {
        // Name the failure class, never the inner text: several variants
        // carry OS/reqwest messages that embed paths or URLs. QA7's
        // group-writable-ancestor refusal reached the first user as a
        // bare "lifecycle operation failed" with nothing to act on.
        DbError::PgEmbed(pg_embed::pg_errors::Error::UnsafePgDirectory(reason)) => {
            format!("embedded PostgreSQL refused an unsafe directory: {reason}")
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::DownloadFailure(_)) => {
            "embedded PostgreSQL binaries could not be downloaded (check network access)".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::PgPackageDigestMismatch { .. }) => {
            "embedded PostgreSQL binaries failed their pinned SHA-256 check".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::UnpinnedPgPackage(_)) => {
            "no pinned embedded PostgreSQL package exists for this platform".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::PgInitFailure) => {
            "embedded PostgreSQL cluster initialization (initdb) failed".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::PgStartFailure) => {
            "embedded PostgreSQL server process exited before becoming ready".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::PgTimedOutError) => {
            "embedded PostgreSQL operation timed out".to_owned()
        }
        DbError::PgEmbed(pg_embed::pg_errors::Error::PgCacheLeaseTimedOut) => {
            "timed out waiting for another process using the embedded PostgreSQL binaries"
                .to_owned()
        }
        DbError::PgEmbed(_) => "embedded PostgreSQL lifecycle operation failed".to_owned(),
        DbError::Sqlx(_) => "embedded PostgreSQL SQL operation failed".to_owned(),
        DbError::Migrate(_) => "embedded PostgreSQL migration failed".to_owned(),
        DbError::Io(source) => format!(
            "embedded PostgreSQL filesystem operation failed ({:?})",
            source.kind()
        ),
        DbError::InvalidCredential(_) => {
            "embedded PostgreSQL credential validation failed".to_owned()
        }
        DbError::CredentialRecovery(_) => {
            "embedded PostgreSQL credential recovery failed".to_owned()
        }
        DbError::ExternalConfiguration { .. } => {
            "external PostgreSQL configuration validation failed".to_owned()
        }
        DbError::InstanceLocked(_) => {
            "embedded PostgreSQL instance ownership validation failed".to_owned()
        }
        DbError::UnsafeProcessCleanup(_) => {
            "embedded PostgreSQL process cleanup was refused".to_owned()
        }
        DbError::NoExistingCluster(_) => {
            "no initialised embedded PostgreSQL cluster exists".to_owned()
        }
        DbError::AttachRefused(_) => {
            "attaching to the running node's database was refused".to_owned()
        }
    }
}

/// Build the only embedded-database error text permitted in local logs or
/// renderer IPC.
pub(crate) fn embedded_startup_error_message(error: &DbError) -> String {
    format!(
        "Embedded PostgreSQL failed to start.\n\
         Reason: {}.\n\
         The persistent database cluster was preserved; automatic destructive recovery is disabled.\n\
         Check disk space, port availability, and the embedded-PostgreSQL debug log.\n\
         Database paths and sensitive diagnostics are intentionally omitted.",
        operator_safe_error(error)
    )
}

#[cfg(test)]
mod tests {
    use super::{embedded_startup_error_message, operator_safe_error, DbError};

    #[test]
    fn unsafe_directory_reason_is_named_for_the_operator() {
        let error = DbError::PgEmbed(pg_embed::pg_errors::Error::UnsafePgDirectory(
            "an ancestor of the database directory is group- or other-writable",
        ));
        let message = embedded_startup_error_message(&error);
        assert!(
            message.contains("group- or other-writable"),
            "startup message must name the cause, got: {message}"
        );
    }

    #[test]
    fn download_failure_inner_text_never_reaches_the_operator() {
        // The reqwest message can embed the download URL; only the
        // failure class may surface.
        let marker = "https://example.invalid/secret-token";
        let error = DbError::PgEmbed(pg_embed::pg_errors::Error::DownloadFailure(
            marker.to_owned(),
        ));
        let safe = operator_safe_error(&error);
        assert!(safe.contains("could not be downloaded"), "got: {safe}");
        assert!(!safe.contains(marker));
        assert!(!safe.contains("secret"));
    }
}
