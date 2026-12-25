// SPDX-License-Identifier: Apache-2.0

//! End-to-end ingest under the restricted external-PostgreSQL runtime role
//! (issue #2087).
//!
//! `api_db::external_pg_roles` proves the grant matrix by driving SQL
//! sessions directly, but the shared `api_db` server connects as the
//! embedded cluster's superuser, so a write the grant manifest forgets
//! would only surface in production. This binary gets its own fresh
//! pg_embed cluster from `common::boot` (cluster-wide fixture roles
//! therefore cannot collide with the `api_db` binary's), provisions the
//! production migration/runtime role split in a dedicated database,
//! boots a second Axum server whose pool is the manifest-provisioned
//! runtime role, and sends a real `POST /ingest/files` through it. The
//! ingest must reach the BLAKE3 snapshot tree and the parser SMT, and a
//! checkpoint build on the same runtime pool must persist — every one
//! of those writes is a grant the manifest has to remember.

mod common;

#[path = "common/checkpoint_pq_key.rs"]
mod checkpoint_pq_key;

use std::ffi::OsString;

use olympus_tauri_lib::anchoring::own_checkpoint::build_and_persist_for_shard;
use olympus_tauri_lib::db::{attach_external, connect_external};
use olympus_tauri_lib::state::{self, AppState};
use olympus_tauri_lib::trust::load_accepted_chain;
use olympus_tauri_lib::{bootstrap, server};
use reqwest::multipart::{Form, Part};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;

struct EnvRestore {
    values: Vec<(&'static str, Option<OsString>)>,
}

impl EnvRestore {
    fn capture(names: &[&'static str]) -> Self {
        Self {
            values: names
                .iter()
                .map(|name| (*name, std::env::var_os(name)))
                .collect(),
        }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, value) in self.values.drain(..) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

fn role_url(base: &str, role: &str, password: &str) -> String {
    let mut url = url::Url::parse(base).expect("embedded PostgreSQL fixture URL");
    url.set_username(role)
        .expect("fixture role is URL-compatible");
    url.set_password(Some(password))
        .expect("fixture password is URL-compatible");
    url.set_query(Some("sslmode=disable"));
    url.to_string()
}

fn fixture_password() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

async fn create_fixture_login_role(pool: &sqlx::PgPool, role: &str, password: &str) {
    assert!(
        role.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
        "fixture role must be a simple trusted identifier"
    );
    assert!(
        password.len() == 32 && password.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "fixture password must be UUID-derived lowercase hex"
    );
    let statement = format!(
        "CREATE ROLE {role} WITH LOGIN PASSWORD '{password}' \
         NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
    );
    // Both interpolated values are constrained above to character sets that
    // exclude SQL metacharacters.
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await
        .unwrap_or_else(|_| panic!("restricted-ingest login provisioning failed"));
}

#[tokio::test]
async fn ingest_and_checkpoint_run_under_restricted_runtime_role() {
    let _restore = EnvRestore::capture(&[
        "OLYMPUS_DATABASE_MIGRATION_URL",
        "OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL",
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGDATABASE",
        "PGUSER",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGAPPNAME",
        "PGOPTIONS",
    ]);
    std::env::remove_var("OLYMPUS_DEV_ALLOW_SINGLE_DATABASE_URL");
    for variable in [
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGDATABASE",
        "PGUSER",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGAPPNAME",
        "PGOPTIONS",
    ] {
        std::env::remove_var(variable);
    }

    // Fresh cluster for this binary; its superuser server is only the
    // fixture admin. The server under test is booted below on the
    // restricted runtime pool.
    let harness = common::boot().await;
    let cluster_admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&harness.database_url)
        .await
        .unwrap_or_else(|_| panic!("restricted-ingest fixture admin connection failed"));

    let migration_password = fixture_password();
    let runtime_password = fixture_password();
    sqlx::query(
        "CREATE ROLE olympus_ingest_owner WITH NOLOGIN NOSUPERUSER \
         NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
    )
    .execute(&cluster_admin)
    .await
    .unwrap_or_else(|_| panic!("restricted-ingest cluster provisioning failed"));
    create_fixture_login_role(
        &cluster_admin,
        "olympus_ingest_migrator",
        &migration_password,
    )
    .await;
    create_fixture_login_role(&cluster_admin, "olympus_ingest_runtime", &runtime_password).await;
    for statement in [
        "CREATE DATABASE olympus_ingest_roles OWNER olympus_ingest_owner",
        "REVOKE ALL PRIVILEGES ON DATABASE olympus_ingest_roles FROM PUBLIC",
        "GRANT CONNECT ON DATABASE olympus_ingest_roles \
         TO olympus_ingest_migrator WITH GRANT OPTION",
        "REVOKE CREATE, TEMPORARY ON DATABASE olympus_ingest_roles \
         FROM olympus_ingest_migrator, olympus_ingest_runtime",
        "ALTER ROLE olympus_ingest_migrator IN DATABASE olympus_ingest_roles \
         SET search_path TO olympus_ingest",
        "ALTER ROLE olympus_ingest_runtime IN DATABASE olympus_ingest_roles \
         SET search_path TO olympus_ingest",
    ] {
        sqlx::query(statement)
            .execute(&cluster_admin)
            .await
            .unwrap_or_else(|_| panic!("restricted-ingest cluster provisioning failed"));
    }

    let mut app_admin_url =
        url::Url::parse(&harness.database_url).expect("parse cluster admin URL");
    app_admin_url.set_path("/olympus_ingest_roles");
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(app_admin_url.as_str())
        .await
        .expect("connect dedicated restricted-ingest database");
    for statement in [
        "REVOKE ALL PRIVILEGES ON SCHEMA public FROM PUBLIC",
        "CREATE SCHEMA olympus_ingest AUTHORIZATION olympus_ingest_migrator",
        "REVOKE ALL PRIVILEGES ON SCHEMA olympus_ingest FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner \
         REVOKE ALL PRIVILEGES ON TABLES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner \
         REVOKE ALL PRIVILEGES ON SEQUENCES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner \
         REVOKE ALL PRIVILEGES ON FUNCTIONS FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner \
         REVOKE ALL PRIVILEGES ON TYPES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner \
         REVOKE ALL PRIVILEGES ON SCHEMAS FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA public \
         REVOKE ALL PRIVILEGES ON TABLES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA public \
         REVOKE ALL PRIVILEGES ON SEQUENCES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA public \
         REVOKE ALL PRIVILEGES ON FUNCTIONS FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA public \
         REVOKE ALL PRIVILEGES ON TYPES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA olympus_ingest \
         REVOKE ALL PRIVILEGES ON TABLES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA olympus_ingest \
         REVOKE ALL PRIVILEGES ON SEQUENCES FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA olympus_ingest \
         REVOKE ALL PRIVILEGES ON FUNCTIONS FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE olympus_ingest_owner IN SCHEMA olympus_ingest \
         REVOKE ALL PRIVILEGES ON TYPES FROM PUBLIC",
    ] {
        sqlx::query(statement)
            .execute(&admin_pool)
            .await
            .unwrap_or_else(|_| panic!("restricted-ingest fixture provisioning failed"));
    }

    let migration_url = role_url(
        app_admin_url.as_str(),
        "olympus_ingest_migrator",
        &migration_password,
    );
    let runtime_url = role_url(
        app_admin_url.as_str(),
        "olympus_ingest_runtime",
        &runtime_password,
    );
    std::env::set_var("OLYMPUS_DATABASE_MIGRATION_URL", &migration_url);

    // Production lifecycle: migrations and grant provisioning run as the
    // migration role; the returned pool is the restricted runtime role.
    let runtime_pool = connect_external(&runtime_url)
        .await
        .expect("live external role policy should accept the fixture");

    let identity: (String, bool, bool) = sqlx::query_as(
        "SELECT session_user::text, \
                pg_catalog.has_schema_privilege(current_user, 'olympus_ingest', 'CREATE'), \
                pg_catalog.pg_has_role(current_user::text, \
                                       'olympus_ingest_migrator'::text, 'MEMBER')",
    )
    .fetch_one(&runtime_pool)
    .await
    .expect("read runtime identity");
    assert_eq!(
        identity,
        ("olympus_ingest_runtime".to_owned(), false, false),
        "the pool under test must be the restricted runtime role"
    );

    // `olympus-trust` attaches beside the node with DATABASE_URL alone, reads
    // the trust list, and refuses a role or transport the node would refuse.
    let operator_pool = attach_external(&runtime_url, false)
        .await
        .expect("operator commands attach beside the running node");
    let chain = load_accepted_chain(&operator_pool)
        .await
        .expect("the runtime role reads the trust list");
    assert!(chain.links.is_empty());
    operator_pool.close().await;
    for (url, production, reason) in [
        (&migration_url, false, "must not be grantable"),
        (&runtime_url, true, "sslmode=verify-full"),
    ] {
        let refused = attach_external(url, production)
            .await
            .expect_err("operator attach must be refused")
            .to_string();
        assert!(refused.contains(reason), "{refused}");
    }

    // Bootstrap and state assembly mirror `common::init`, except every
    // write lands through the runtime pool: a forgotten grant fails here
    // or at ingest, not in production.
    let bootstrap_result = bootstrap::run(&runtime_pool)
        .await
        .expect("bootstrap should succeed under the runtime role");
    let api_key = bootstrap_result
        .freshly_generated
        .system_api_key
        .clone()
        .expect("a fresh database mints the system API key once (ADR-0048 step 6)");

    let mut app_state = AppState::new(Some(runtime_pool.clone()));
    app_state.dev_seed = bootstrap_result
        .dev_seed
        .map(|seed| std::sync::Arc::new(zeroize::Zeroizing::new(seed)));
    app_state.credential_pq_key = bootstrap_result.credential_pq_key.clone();
    app_state.redaction_blind_secret =
        state::resolve_redaction_blind_secret(state::secret_bytes(&app_state.dev_seed));

    let addr = server::start(app_state)
        .await
        .expect("runtime-role server should start");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .pool_max_idle_per_host(0)
        .build()
        .expect("reqwest client");

    // Exercise signup before any non-system account exists, without an operator
    // key. This binary has only one test; no parallel test uses this environment.
    {
        let _restore_admin = EnvRestore::capture(&["OLYMPUS_ADMIN_KEY"]);
        std::env::remove_var("OLYMPUS_ADMIN_KEY");
        let non_system_users: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role != 'system'")
                .fetch_one(&runtime_pool)
                .await
                .expect("count accounts in the fresh database");
        assert_eq!(non_system_users, 0);

        let scopes: String = sqlx::query_scalar(
            "SELECT k.scopes FROM api_keys k JOIN users u ON u.id = k.user_id
             WHERE u.role = 'system' AND k.name = 'system-bootstrap'",
        )
        .fetch_one(&runtime_pool)
        .await
        .expect("fresh system key scopes");
        assert_eq!(
            serde_json::from_str::<Value>(&scopes).unwrap(),
            serde_json::json!(["read", "write"])
        );

        // Simulate the prior schema's system key without real deployment data.
        sqlx::query(
            "UPDATE api_keys SET scopes = $1 WHERE name = 'system-bootstrap'
             AND user_id IN (SELECT id FROM users WHERE role = 'system')",
        )
        .bind(r#"["read","write","admin"]"#)
        .execute(&runtime_pool)
        .await
        .expect("persist legacy scope fixture");
        let admin = client
            .get(format!("http://{addr}/admin/users"))
            .header("x-api-key", &api_key)
            .send()
            .await
            .expect("legacy system key admin probe");
        assert_eq!(admin.status(), 403, "legacy scope must not grant admin");

        let signup_email = "first-user@example.test";
        let signup = client
            .post(format!("http://{addr}/auth/register"))
            .json(&serde_json::json!({
                "email": signup_email,
                "password": "test-only-strong-passphrase",
                "scopes": ["read", "verify"],
            }))
            .send()
            .await
            .expect("public signup on fresh database");
        assert_eq!(signup.status(), 201);
        let signup: Value = signup.json().await.expect("public signup response");
        assert_eq!(signup["scopes"], serde_json::json!(["read", "verify"]));
        let role: String = sqlx::query_scalar("SELECT role FROM users WHERE email = $1")
            .bind(signup_email)
            .fetch_one(&runtime_pool)
            .await
            .expect("read first user's persisted role");
        assert_eq!(role, "user");
    }

    let operator = client
        .get(format!("http://{addr}/admin/users"))
        .header("x-admin-key", &harness.admin_key)
        .send()
        .await
        .expect("explicit operator access after legacy fixture");
    assert_eq!(operator.status(), 200);

    // Declared JSON, so ingest canonicalizes, commits the snapshot leaf,
    // and commits the parser-SMT leaf — the full write path.
    let body = format!(
        "{{ \"restricted_role_ingest\": \"{}\" }}",
        uuid::Uuid::new_v4()
    );
    let response = client
        .post(format!("http://{addr}/ingest/files"))
        .header("x-api-key", &api_key)
        .multipart(Form::new().part(
            "file",
            Part::bytes(body.into_bytes()).file_name("restricted-role.json"),
        ))
        .send()
        .await
        .expect("POST /ingest/files under runtime role");
    assert_eq!(
        response.status(),
        201,
        "ingest must succeed under the restricted runtime role"
    );
    let ingested: Value = response.json().await.expect("ingest JSON");
    assert_eq!(ingested["canonicalized_json"], true);
    assert_eq!(ingested["shard_id"], "files");
    let proof_id = ingested["proof_id"].as_str().expect("proof_id").to_owned();

    let committed: (bool, bool, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT snapshot_committed, smt_committed, snapshot_index, snapshot_size \
         FROM ingest_records WHERE proof_id = $1",
    )
    .bind(&proof_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("read committed ingest record as runtime role");
    assert_eq!(
        committed,
        (true, true, Some(0), Some(1)),
        "snapshot tree and parser SMT must both commit under the runtime role"
    );

    // Checkpoint build on the same pool: rebuilds the shard tree, signs,
    // and persists the checkpoint + frontier rows.
    let pq_key = checkpoint_pq_key::checkpoint_signing_key();
    let checkpoint = build_and_persist_for_shard(&runtime_pool, Some(&pq_key), "files")
        .await
        .expect("checkpoint build under runtime role")
        .expect("parser SMT and snapshot tree agree after ingest");
    assert_eq!(checkpoint.shard_id, "files");
    assert_eq!(checkpoint.tree_size, 1);

    let persisted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM own_checkpoints WHERE shard_id = 'files' AND tree_size = 1",
    )
    .fetch_one(&runtime_pool)
    .await
    .expect("read persisted checkpoint as runtime role");
    assert_eq!(persisted, 1);

    runtime_pool.close().await;
    admin_pool.close().await;
    cluster_admin.close().await;
}
