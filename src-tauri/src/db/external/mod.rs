// SPDX-License-Identifier: Apache-2.0

mod connection;
mod grants;
mod hardening;
mod inventory;
mod locks;
mod session;
#[cfg(test)]
mod tests;

use super::{DbError, DEV_ALLOW_SINGLE_DATABASE_URL_ENV, MIGRATION_DATABASE_URL_ENV};
use connection::{
    external_pg_connect_options, external_pg_connection_plan, validate_external_pg_ambient_options,
    ExternalPgConnectionPlan, EXTERNAL_PG_AMBIENT_ENV_VARS,
};
use grants::{
    probe_external_pg_runtime_privileges, provision_external_pg_runtime_privileges,
    validate_external_pg_runtime_privileges,
};
use hardening::{
    harden_external_pg_before_migrations, probe_external_pg_maintenance,
    set_external_pg_runtime_connect, validate_external_pg_quiescence,
};
use inventory::{
    probe_external_pg_closed_catalog, probe_external_pg_trusted_boundary,
    validate_external_pg_closed_catalog, validate_external_pg_trusted_boundary,
};
use locks::{
    acquire_external_pg_maintenance_lock, acquire_external_pg_runtime_lock,
    external_pg_runtime_lock_is_held, release_external_pg_maintenance_lock,
};
use session::{
    probe_external_pg_connection, runtime_is_member_of_migration_role, session_policy_error,
    validate_external_pg_migration_maintenance_authority, validate_external_pg_session,
    validate_external_pg_session_pair, ExternalPgExpectedSession, ExternalPgSessionAttestation,
    ExternalPgSessionKind, ExternalPgSessionPolicyError,
};
use sqlx::postgres::{PgConnection, PgPoolOptions};
use sqlx::{Connection, PgPool};
use std::time::Duration;

fn session_policy_sqlx_error(error: ExternalPgSessionPolicyError) -> sqlx::Error {
    sqlx::Error::Configuration(Box::new(error))
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|value| {
        let value = value.trim();
        value == "1"
            || value.eq_ignore_ascii_case("true")
            || value.eq_ignore_ascii_case("yes")
            || value.eq_ignore_ascii_case("on")
    })
}

async fn attest_external_pg_trusted_boundary(
    connection: &mut PgConnection,
    migration_role: &str,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    let trusted_boundary =
        probe_external_pg_trusted_boundary(connection, migration_role, runtime_role).await?;
    validate_external_pg_trusted_boundary(&trusted_boundary).map_err(session_policy_sqlx_error)
}

async fn attest_external_pg_control_plane(
    connection: &mut PgConnection,
    migration_role: &str,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    attest_external_pg_trusted_boundary(connection, migration_role, runtime_role).await?;
    let (closed_catalog, semantic_inventory) = probe_external_pg_closed_catalog(connection).await?;
    validate_external_pg_closed_catalog(&closed_catalog, &semantic_inventory)
        .map_err(session_policy_sqlx_error)
}

async fn external_pg_runtime_is_quiescent(
    connection: &mut PgConnection,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    let maintenance = probe_external_pg_maintenance(connection, runtime_role).await?;
    validate_external_pg_quiescence(&maintenance).map_err(session_policy_sqlx_error)
}

async fn enter_external_pg_maintenance(
    connection: &mut PgConnection,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    set_external_pg_runtime_connect(connection, runtime_role, false).await?;
    external_pg_runtime_is_quiescent(connection, runtime_role).await
}

async fn reassert_external_pg_fail_closed(
    connection: &mut PgConnection,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    harden_external_pg_before_migrations(connection, runtime_role).await?;
    external_pg_runtime_is_quiescent(connection, runtime_role).await
}

async fn prepare_external_pg_release_policy(
    connection: &mut PgConnection,
    migration_role: &str,
    runtime_role: &str,
) -> Result<(), sqlx::Error> {
    harden_external_pg_before_migrations(connection, runtime_role).await?;
    attest_external_pg_control_plane(connection, migration_role, runtime_role).await?;
    provision_external_pg_runtime_privileges(connection, runtime_role).await
}

/// A runtime-pool failure after the exclusive-to-shared handoff may be cleaned
/// up only after this same session has reacquired the exact exclusive lock.
/// The migration session keeps its shared lock throughout the handoff, so
/// another writer cannot slip into an unlocked interval. If another shared
/// holder exists, this fails without changing CONNECT or object privileges and
/// leaves recovery to the operator.
///
/// Same-session reacquisition is sound, and deliberately so. PostgreSQL's
/// "a session never conflicts with its own advisory locks" rule excuses only
/// conflicts against locks *this* session holds; a lock held by any **other**
/// session still conflicts, so `pg_try_advisory_lock` here fails whenever
/// another session holds the shared (or exclusive) form. Combined with this
/// session's own shared hold — which no other session can upgrade past — a
/// successful reacquisition is exactly global exclusivity. Issue #1613 item 2
/// proposed replacing this with a separate verification session on the premise
/// that the same-session attempt always succeeds; that premise is false, and
/// acting on it would have required dropping the shared hold first, opening the
/// unlocked interval this design exists to prevent. The semantics are pinned by
/// `handoff_recovery_reacquisition_conflicts_with_other_sessions`.
async fn recover_external_pg_handoff_failure(
    connection: &mut PgConnection,
    runtime_role: &str,
    shared_development_identity: bool,
) -> bool {
    if shared_development_identity {
        return true;
    }
    if !acquire_external_pg_maintenance_lock(connection).await {
        return false;
    }
    set_external_pg_runtime_connect(connection, runtime_role, false)
        .await
        .is_ok()
        && reassert_external_pg_fail_closed(connection, runtime_role)
            .await
            .is_ok()
}

#[derive(Clone)]
struct ExternalPgRuntimeAttestationContext {
    migration_attestation: ExternalPgSessionAttestation,
    migration_role: String,
    runtime_expected: ExternalPgExpectedSession,
    runtime_kind: ExternalPgSessionKind,
    shared_development_identity: bool,
}

impl ExternalPgRuntimeAttestationContext {
    /// Per-checkout attestation: the shared lifecycle lock and the session
    /// identity/policy boundary.
    ///
    /// These are the properties a *live session* can drift on — a lock dropped
    /// out from under us, a `SET ROLE`/`search_path` change, a role-membership
    /// grant — so they are re-verified on every pool checkout.
    ///
    /// The control-plane half (trusted boundary, closed catalog, privilege
    /// matrix) is deliberately **not** repeated here; see [`Self::attest`].
    async fn attest_session(&self, connection: &mut PgConnection) -> Result<(), sqlx::Error> {
        let runtime_lock_held =
            external_pg_runtime_lock_is_held(connection)
                .await
                .map_err(|_| {
                    session_policy_sqlx_error(session_policy_error(
                        "the live runtime-lock attestation query failed",
                    ))
                })?;
        if !runtime_lock_held {
            return Err(session_policy_sqlx_error(session_policy_error(
                "the live runtime session does not hold the shared database lifecycle lock",
            )));
        }

        let runtime_probe = probe_external_pg_connection(connection)
            .await
            .map_err(|_| {
                session_policy_sqlx_error(session_policy_error(
                    "the live session attestation query failed",
                ))
            })?;
        let runtime_attestation =
            validate_external_pg_session(runtime_probe, &self.runtime_expected, self.runtime_kind)
                .map_err(session_policy_sqlx_error)?;
        let runtime_is_member = if self.shared_development_identity {
            false
        } else {
            runtime_is_member_of_migration_role(connection, &self.migration_role)
                .await
                .map_err(|_| {
                    session_policy_sqlx_error(session_policy_error(
                        "the live role-membership attestation query failed",
                    ))
                })?
        };
        validate_external_pg_session_pair(
            &self.migration_attestation,
            &runtime_attestation,
            runtime_is_member,
            self.shared_development_identity,
        )
        .map_err(session_policy_sqlx_error)?;
        Ok(())
    }

    /// Per-physical-connection attestation: [`Self::attest_session`] plus the
    /// control plane — trusted boundary, closed release catalog (a full
    /// semantic-inventory materialisation), and the four runtime privilege
    /// probes.
    ///
    /// Run from `after_connect` only, i.e. exactly once per physical
    /// connection. It costs seven round trips beyond `attest_session`'s three —
    /// one trusted-boundary probe, two closed-catalog probes (one of which
    /// materialises the whole semantic inventory: measured at ~33 ms warm,
    /// ~320 ms cold on a freshly migrated PostgreSQL 16 database), and four
    /// privilege probes.
    ///
    /// Repeating that on every checkout (as this hook pair originally did) buys
    /// no safety: schema and ACL state can only be mutated while holding the
    /// **exclusive** maintenance lock, and every runtime connection holds the
    /// **shared** form for its whole lifetime. A shared hold in one session
    /// denies an exclusive acquisition in any other — verified against a real
    /// server by `handoff_recovery_reacquisition_conflicts_with_other_sessions`
    /// — so no maintenance mutation can occur while a runtime connection
    /// exists, and that lock hold is exactly what `attest_session` re-proves on
    /// each checkout (issue #1613 item 3).
    async fn attest(&self, connection: &mut PgConnection) -> Result<(), sqlx::Error> {
        self.attest_session(connection).await?;
        if !self.shared_development_identity {
            attest_external_pg_control_plane(
                connection,
                &self.migration_role,
                &self.runtime_expected.username,
            )
            .await
            .map_err(|_| {
                session_policy_sqlx_error(session_policy_error(
                    "the live trusted-boundary or closed-catalog attestation failed",
                ))
            })?;
            let (tables, columns, sequences, other) =
                probe_external_pg_runtime_privileges(connection, &self.migration_role)
                    .await
                    .map_err(|_| {
                        session_policy_sqlx_error(session_policy_error(
                            "the live runtime privilege attestation query failed",
                        ))
                    })?;
            validate_external_pg_runtime_privileges(&tables, &columns, &sequences, &other)
                .map_err(session_policy_sqlx_error)?;
        }
        Ok(())
    }
}

/// Refuse ambient `PG*` variables, which SQLx would import into a connection.
pub(super) fn refuse_ambient_pg_env() -> Result<(), DbError> {
    validate_external_pg_ambient_options(
        EXTERNAL_PG_AMBIENT_ENV_VARS
            .iter()
            .copied()
            .find(|name| std::env::var_os(name).is_some()),
    )
}

/// Connect an operator command to a node's external database as the runtime
/// role, whether or not the node is running.
///
/// It needs `DATABASE_URL` only, never the migration credential, and changes
/// no schema or grant. The session must hold the shared lifecycle lock, so no
/// migration can run beneath it, pass the node's own runtime-session policy,
/// and see exactly this release's catalog. A node starting at that moment
/// cannot take the exclusive lock and must be started again.
pub async fn attach_external(database_url: &str, production: bool) -> Result<PgPool, DbError> {
    refuse_ambient_pg_env()?;
    let shared_identity = env_flag_enabled(DEV_ALLOW_SINGLE_DATABASE_URL_ENV);
    if production && shared_identity {
        return Err(DbError::ExternalConfiguration {
            variable: DEV_ALLOW_SINGLE_DATABASE_URL_ENV,
            reason: "is development-only and forbidden in production",
        });
    }
    let options = external_pg_connect_options(database_url, "DATABASE_URL", production)?;
    let expected = ExternalPgExpectedSession::from_options(&options);
    let kind = if shared_identity {
        ExternalPgSessionKind::SharedDevelopment
    } else {
        ExternalPgSessionKind::Runtime
    };
    // Driver errors can carry credential-bearing context, so only the static
    // policy reasons are reported.
    let refused = |reason: &str| DbError::AttachRefused(reason.to_owned());
    // One connection first, because the pool reports a failed hook only as a
    // timeout.
    let mut connection = PgConnection::connect_with(&options)
        .await
        .map_err(|_| refused("could not connect to the database DATABASE_URL names"))?;
    attest_operator_session(&mut connection, &expected, kind)
        .await
        .map_err(|error| refused(error.reason))?;
    drop(connection.close().await);
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .max_lifetime(None::<Duration>)
        .idle_timeout(None::<Duration>)
        .after_connect(move |connection, _metadata| {
            let expected = expected.clone();
            Box::pin(async move {
                attest_operator_session(connection, &expected, kind)
                    .await
                    .map_err(session_policy_sqlx_error)
            })
        })
        .connect_with(options)
        .await
        .map_err(|_| refused("the database connection was lost while opening it"))
}

async fn attest_operator_session(
    connection: &mut PgConnection,
    expected: &ExternalPgExpectedSession,
    kind: ExternalPgSessionKind,
) -> Result<(), ExternalPgSessionPolicyError> {
    if !acquire_external_pg_runtime_lock(connection).await {
        return Err(session_policy_error(
            "the shared database lifecycle lock is unavailable; a node may be starting",
        ));
    }
    let probe = probe_external_pg_connection(connection)
        .await
        .map_err(|_| session_policy_error("the live session attestation query failed"))?;
    validate_external_pg_session(probe, expected, kind)?;
    let (catalog, inventory) = probe_external_pg_closed_catalog(connection)
        .await
        .map_err(|_| session_policy_error("the release-catalog query failed"))?;
    validate_external_pg_closed_catalog(&catalog, &inventory)
}

/// Connect to an externally managed PostgreSQL instance.
/// Returns `None` on configuration, connection, migration, or attestation
/// failure so the server still starts and DB-backed routes return 503.
///
/// Production requires distinct runtime and migration roles, both using
/// `sslmode=verify-full` against the same database target. The migration
/// connection holds the exclusive form of a database-scoped advisory lock
/// across the complete maintenance lifecycle: runtime CONNECT is revoked,
/// quiescence is proved, existing/default ACLs are hardened, migrations run,
/// the closed release catalog is verified, exact grants are installed, and
/// only then is runtime CONNECT restored. Before releasing the exclusive lock,
/// that same session acquires the shared form; every physical runtime
/// connection then acquires that shared lifecycle lock once, on connect. The
/// migration session closes only after the pool has a shared-lock keeper, so
/// there is no unlocked handoff window. Explicit development mode can reuse
/// `DATABASE_URL` only when `OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL=true`.
///
/// Attestation is split by cost and by what can actually drift
/// (`ExternalPgRuntimeAttestationContext`): `after_connect` runs the full
/// attestation once per physical connection — session policy **and** the
/// control plane (trusted boundary, closed catalog, privilege matrix) — while
/// `before_acquire` re-proves the shared lock hold and the session
/// identity/policy boundary on every checkout. The control plane is not
/// re-swept per checkout because mutating it requires the exclusive lock, which
/// cannot be held while any runtime connection holds the shared form.
///
/// Configuration, connection, or migration failure leaves DB-backed routes
/// unavailable. External connection errors are deliberately not formatted
/// into logs because a driver error may contain credential-bearing context.
pub async fn connect_external(database_url: &str) -> Option<PgPool> {
    if let Err(error) = refuse_ambient_pg_env() {
        eprintln!("[olympus-desktop] {error} — DB-backed routes return 503");
        return None;
    }

    let migration_url = std::env::var(MIGRATION_DATABASE_URL_ENV).ok();
    let plan = match external_pg_connection_plan(
        database_url,
        migration_url.as_deref(),
        env_flag_enabled(DEV_ALLOW_SINGLE_DATABASE_URL_ENV),
        crate::env::enforces_production_gates(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("[olympus-desktop] {error} — DB-backed routes return 503");
            return None;
        }
    };
    drop(migration_url);

    let ExternalPgConnectionPlan {
        migration,
        runtime,
        shared_development_identity,
    } = plan;
    let migration_expected = ExternalPgExpectedSession::from_options(&migration);
    let runtime_expected = ExternalPgExpectedSession::from_options(&runtime);
    let migration_kind = if shared_development_identity {
        ExternalPgSessionKind::SharedDevelopment
    } else {
        ExternalPgSessionKind::Migration
    };

    let mut migration_connection = match PgConnection::connect_with(&migration).await {
        Ok(connection) => connection,
        Err(_) => {
            eprintln!(
                "[olympus-desktop] external migration database connection failed — \
                 DB-backed routes return 503"
            );
            return None;
        }
    };

    let maintenance_lock_acquired =
        acquire_external_pg_maintenance_lock(&mut migration_connection).await;
    if !maintenance_lock_acquired {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_expected.username,
            shared_development_identity,
            AbandonStrategy::CloseOnly,
            "external database maintenance lock is unavailable — DB-backed routes return 503",
            None,
        )
        .await;
        return None;
    }

    let migration_probe = match probe_external_pg_connection(&mut migration_connection).await {
        Ok(probe) => probe,
        Err(_) => {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReleaseLock,
                "external migration database session attestation failed — DB-backed routes return 503",
                None,
            )
            .await;
            return None;
        }
    };

    if !shared_development_identity {
        if validate_external_pg_migration_maintenance_authority(
            &migration_probe,
            &migration_expected,
        )
        .is_err()
        {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReleaseLock,
                "external migration maintenance authority attestation failed — DB-backed routes return 503",
                None,
            )
            .await;
            return None;
        }

        let maintenance_ready =
            enter_external_pg_maintenance(&mut migration_connection, &runtime_expected.username)
                .await;
        if maintenance_ready.is_err() {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReleaseLock,
                "external database did not enter a fail-closed, quiescent maintenance state — DB-backed routes return 503",
                None,
            )
            .await;
            return None;
        }
    }

    let migration_attestation = match validate_external_pg_session(
        migration_probe,
        &migration_expected,
        migration_kind,
    ) {
        Ok(attestation) => attestation,
        Err(_) => {
            abandon_external_pg_migration(
                    migration_connection,
                    &runtime_expected.username,
                    shared_development_identity,
                    AbandonStrategy::ReleaseLock,
                    "external migration database session attestation failed — DB-backed routes return 503",
                    None,
                )
                .await;
            return None;
        }
    };

    if !shared_development_identity {
        if harden_external_pg_before_migrations(
            &mut migration_connection,
            &runtime_expected.username,
        )
        .await
        .is_err()
        {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReleaseLock,
                "external database pre-migration hardening failed — DB-backed routes return 503",
                None,
            )
            .await;
            return None;
        }
        if attest_external_pg_trusted_boundary(
            &mut migration_connection,
            &migration_attestation.session_user,
            &runtime_expected.username,
        )
        .await
        .is_err()
        {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReleaseLock,
                "external database trusted-boundary attestation failed before migrations — DB-backed routes return 503",
                None,
            )
            .await;
            return None;
        }
    }

    if sqlx::migrate!("../migrations")
        .run(&mut migration_connection)
        .await
        .is_err()
    {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_expected.username,
            shared_development_identity,
            AbandonStrategy::ReassertFailClosedThenRelease,
            "migrations failed against external database — DB-backed routes return 503",
            Some(
                "external migration failure also prevented automatic fail-closed cleanup; \
                 apply the documented operator recovery procedure",
            ),
        )
        .await;
        return None;
    }

    if !shared_development_identity {
        let post_migration_policy_ready = prepare_external_pg_release_policy(
            &mut migration_connection,
            &migration_attestation.session_user,
            &runtime_expected.username,
        )
        .await;
        if post_migration_policy_ready.is_err() {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_expected.username,
                shared_development_identity,
                AbandonStrategy::ReassertFailClosedThenRelease,
                "external post-migration catalog or privilege policy failed — DB-backed routes return 503",
                Some(
                    "external policy failure also prevented automatic fail-closed cleanup; \
                     apply the documented operator recovery procedure",
                ),
            )
            .await;
            return None;
        }
    }

    let post_migration_attestation = probe_external_pg_connection(&mut migration_connection)
        .await
        .and_then(|probe| {
            validate_external_pg_session(probe, &migration_expected, migration_kind)
                .map_err(session_policy_sqlx_error)
        });
    if !matches!(
        post_migration_attestation,
        Ok(ref attestation) if attestation == &migration_attestation
    ) {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_expected.username,
            shared_development_identity,
            AbandonStrategy::HardenThenRelease,
            "external migration database post-migration session attestation failed — DB-backed routes return 503",
            None,
        )
        .await;
        return None;
    }

    let runtime_role = runtime_expected.username.clone();
    let runtime_kind = if shared_development_identity {
        ExternalPgSessionKind::SharedDevelopment
    } else {
        ExternalPgSessionKind::Runtime
    };
    let attestation_context = ExternalPgRuntimeAttestationContext {
        migration_role: migration_attestation.session_user.clone(),
        migration_attestation,
        runtime_expected,
        runtime_kind,
        shared_development_identity,
    };
    let after_connect_context = attestation_context.clone();
    let before_acquire_context = attestation_context;
    let runtime_pool_options = PgPoolOptions::new()
        .min_connections(1)
        .max_lifetime(None::<Duration>)
        .idle_timeout(None::<Duration>)
        .after_connect(move |connection, _metadata| {
            let context = after_connect_context.clone();
            Box::pin(async move {
                if !acquire_external_pg_runtime_lock(connection).await {
                    return Err(session_policy_sqlx_error(session_policy_error(
                        "the shared database lifecycle lock is unavailable",
                    )));
                }
                context.attest(connection).await
            })
        })
        .before_acquire(move |connection, _metadata| {
            let context = before_acquire_context.clone();
            Box::pin(async move {
                context.attest_session(connection).await?;
                Ok(true)
            })
        });

    if !shared_development_identity
        && set_external_pg_runtime_connect(&mut migration_connection, &runtime_role, true)
            .await
            .is_err()
    {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_role,
            shared_development_identity,
            AbandonStrategy::ReassertFailClosedThenRelease,
            "external runtime CONNECT restoration failed — DB-backed routes return 503",
            Some(
                "runtime CONNECT restoration failure also prevented automatic fail-closed \
                 cleanup; apply the documented operator recovery procedure",
            ),
        )
        .await;
        return None;
    }

    if !acquire_external_pg_runtime_lock(&mut migration_connection).await {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_role,
            shared_development_identity,
            AbandonStrategy::RevokeRuntimeConnectThenRelease,
            "external shared database lifecycle lock acquisition failed — DB-backed routes return 503",
            Some(
                "runtime-lock handoff failure also prevented automatic fail-closed cleanup; \
                 apply the documented operator recovery procedure",
            ),
        )
        .await;
        return None;
    }

    let maintenance_lock_released =
        release_external_pg_maintenance_lock(&mut migration_connection).await;
    if !maintenance_lock_released {
        abandon_external_pg_migration(
            migration_connection,
            &runtime_role,
            shared_development_identity,
            AbandonStrategy::RecoverHandoffThenClose,
            "external database maintenance lock release failed — DB-backed routes return 503",
            Some(
                "maintenance-lock failure also prevented automatic fail-closed cleanup; \
                 apply the documented operator recovery procedure",
            ),
        )
        .await;
        return None;
    }

    let runtime_pool = match runtime_pool_options.connect_with(runtime).await {
        Ok(pool) => pool,
        Err(_) => {
            abandon_external_pg_migration(
                migration_connection,
                &runtime_role,
                shared_development_identity,
                AbandonStrategy::RecoverHandoffThenClose,
                "external runtime database connection or session attestation failed — DB-backed routes return 503",
                Some(
                    "runtime connection failure also prevented automatic fail-closed cleanup; \
                     apply the documented operator recovery procedure",
                ),
            )
            .await;
            return None;
        }
    };

    // `connect_with` establishes the configured minimum connection before it
    // returns. Its after-connect hook has therefore installed and attested at
    // least one shared lifecycle lock before this handoff keeper is closed.
    let _ = migration_connection.close().await;
    Some(runtime_pool)
}

/// How a failed [`connect_external`] path gives up the migration connection.
///
/// Each arm performs exactly the cleanup that path is allowed to perform. The
/// ones whose cleanup can itself fail report whether the database was left
/// fail-closed, which is what the operator-recovery warning is keyed on.
enum AbandonStrategy {
    /// The maintenance lock was never acquired, so only the connection is closed.
    CloseOnly,
    /// Release the exclusive maintenance lock, then close.
    ReleaseLock,
    /// Re-assert the fail-closed runtime policy, release the lock, then close.
    ReassertFailClosedThenRelease,
    /// Re-harden the runtime policy when the identities are distinct, release, close.
    HardenThenRelease,
    /// Revoke runtime CONNECT and re-assert fail-closed, release, then close.
    RevokeRuntimeConnectThenRelease,
    /// The release itself failed: prove exclusivity again and close — never re-release.
    RecoverHandoffThenClose,
}

/// Abandon the migration connection on one of [`connect_external`]'s failure
/// paths.
///
/// This exists so every failure path cleans up in one place: the cleanup is a
/// fail-closed security boundary, and a copy-pasted "release, close, log" block
/// per branch is how a step silently goes missing from one of them. The
/// connection is taken by value on purpose — the caller has already decided to
/// give it up, and it must not be usable afterwards.
///
/// `cleanup_failure_message` is `Some` only for the strategies whose cleanup can
/// fail; when that cleanup fails the operator must recover by hand, and the
/// warning is emitted before the primary message exactly as before.
async fn abandon_external_pg_migration(
    mut connection: PgConnection,
    runtime_role: &str,
    shared_development_identity: bool,
    strategy: AbandonStrategy,
    message: &str,
    cleanup_failure_message: Option<&str>,
) {
    let mut fail_closed = true;
    match strategy {
        AbandonStrategy::CloseOnly => {}
        AbandonStrategy::ReleaseLock => {
            let _ = release_external_pg_maintenance_lock(&mut connection).await;
        }
        AbandonStrategy::ReassertFailClosedThenRelease => {
            fail_closed = shared_development_identity
                || reassert_external_pg_fail_closed(&mut connection, runtime_role)
                    .await
                    .is_ok();
            let _ = release_external_pg_maintenance_lock(&mut connection).await;
        }
        AbandonStrategy::HardenThenRelease => {
            if !shared_development_identity {
                let _ = harden_external_pg_before_migrations(&mut connection, runtime_role).await;
            }
            let _ = release_external_pg_maintenance_lock(&mut connection).await;
        }
        AbandonStrategy::RevokeRuntimeConnectThenRelease => {
            fail_closed = shared_development_identity
                || (set_external_pg_runtime_connect(&mut connection, runtime_role, false)
                    .await
                    .is_ok()
                    && reassert_external_pg_fail_closed(&mut connection, runtime_role)
                        .await
                        .is_ok());
            let _ = release_external_pg_maintenance_lock(&mut connection).await;
        }
        AbandonStrategy::RecoverHandoffThenClose => {
            fail_closed = recover_external_pg_handoff_failure(
                &mut connection,
                runtime_role,
                shared_development_identity,
            )
            .await;
        }
    }
    let _ = connection.close().await;
    if !fail_closed {
        if let Some(cleanup_failure_message) = cleanup_failure_message {
            eprintln!("[olympus-desktop] {cleanup_failure_message}");
        }
    }
    eprintln!("[olympus-desktop] {message}");
}
