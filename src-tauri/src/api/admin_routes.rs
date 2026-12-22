// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared route constants for admin mutation policy.

pub const ADMIN_SCOPE: &str = "admin";

pub const ADMIN_SHARDS: &str = "/admin/shards";
pub const ADMIN_SHARD_QUORUM_THRESHOLD: &str =
    "/admin/shards/{shard_id}/checkpoint-quorum-threshold";
pub const ADMIN_SHARD_QUORUM_MODE: &str = "/admin/shards/{shard_id}/checkpoint-quorum-mode";
pub const ADMIN_USERS: &str = "/admin/users";
pub const ADMIN_USER_KEYS: &str = "/admin/users/{user_id}/keys";
pub const ADMIN_USER_ROLE: &str = "/admin/users/{user_id}/role";
pub const ADMIN_KEY_SCOPES: &str = "/admin/keys/{key_id}/scopes";
pub const ADMIN_KEY: &str = "/admin/keys/{key_id}";

pub const AUTH_REGISTER: &str = "/auth/register";
pub const AUTH_WHOAMI: &str = "/auth/whoami";
pub const AUTH_LOGIN: &str = "/auth/login";
pub const AUTH_REISSUE_KEY: &str = "/auth/reissue-key";
pub const AUTH_KEYS: &str = "/auth/keys";
pub const AUTH_KEY: &str = "/auth/keys/{key_id}";
pub const AUTH_ME: &str = "/auth/me";
pub const AUTH_ADMIN_USERS: &str = "/auth/admin/users";
pub const AUTH_ADMIN_USER: &str = "/auth/admin/users/{user_id}";
pub const AUTH_RECOVERY_REQUEST: &str = "/auth/recovery/request";
pub const AUTH_RECOVERY_COMPLETE: &str = "/auth/recovery/complete";
/// Break-glass admin key replacement. Deliberately absent from
/// [`SIGNED_ADMIN_MUTATION_ROUTES`], like [`KEY_OPERATOR_ENROLL`]: its caller
/// has lost the identity that would sign. It demands two secrets instead.
pub const AUTH_RECOVERY_ADMIN_KEY: &str = "/auth/recovery/admin-key";

pub const KEY_ADMIN_GENERATE: &str = "/key/admin/generate";
pub const KEY_ADMIN_RELOAD_KEYS: &str = "/key/admin/reload-keys";
pub const KEY_SIGNING: &str = "/key/signing";
pub const KEY_SIGNING_KEY: &str = "/key/signing/{key_id}";
pub const KEY_SIGNING_DEV_GENERATE: &str = "/key/signing/dev-generate";
pub const KEY_OPERATOR_ENROLL: &str = "/key/operator/enroll";

pub const FEDERATION_PEERS: &str = "/federation/peers";
pub const FEDERATION_ANCHORS: &str = "/federation/anchors";
pub const FEDERATION_PEER: &str = "/federation/peers/{peer_id}";
pub const FEDERATION_PEER_TRUST: &str = "/federation/peers/{peer_id}/trust";
pub const FEDERATION_CHECKPOINTS: &str = "/federation/checkpoints";
pub const FEDERATION_STATUS: &str = "/federation/status";
pub const FEDERATION_IDENTITY_ROTATE: &str = "/federation/identity/rotate";
pub const FEDERATION_SMT_RECONCILE: &str = "/federation/smt-reconcile";
pub const FEDERATION_SMT_RECONCILE_V2: &str = "/federation/smt-reconcile/v2";

/// Credential issuance and revocation have the node SLH-DSA-sign on the
/// caller's behalf, so they are admin mutations like the rest of this table:
/// an admin API key alone must not be enough to mint or revoke a credential
/// (V8 audit P2).
pub const CREDENTIALS: &str = "/credentials";
pub const CREDENTIAL_REVOKE: &str = "/credentials/{id}/revoke";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedAdminMutationRoute {
    pub method: &'static str,
    pub path_pattern: &'static str,
    pub scope: &'static str,
}

pub const SIGNED_ADMIN_MUTATION_ROUTES: &[SignedAdminMutationRoute] = &[
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: ADMIN_SHARDS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "PATCH",
        path_pattern: ADMIN_SHARD_QUORUM_THRESHOLD,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "PATCH",
        path_pattern: ADMIN_SHARD_QUORUM_MODE,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: ADMIN_USER_KEYS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "PATCH",
        path_pattern: ADMIN_USER_ROLE,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "PATCH",
        path_pattern: ADMIN_KEY_SCOPES,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "DELETE",
        path_pattern: ADMIN_KEY,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: AUTH_ADMIN_USERS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "DELETE",
        path_pattern: AUTH_ADMIN_USER,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: KEY_ADMIN_GENERATE,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: KEY_ADMIN_RELOAD_KEYS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: FEDERATION_PEERS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: FEDERATION_ANCHORS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "DELETE",
        path_pattern: FEDERATION_PEER,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "PUT",
        path_pattern: FEDERATION_PEER_TRUST,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: FEDERATION_IDENTITY_ROTATE,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: FEDERATION_SMT_RECONCILE,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: FEDERATION_SMT_RECONCILE_V2,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: CREDENTIALS,
        scope: ADMIN_SCOPE,
    },
    SignedAdminMutationRoute {
        method: "POST",
        path_pattern: CREDENTIAL_REVOKE,
        scope: ADMIN_SCOPE,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_ADMIN_SCOPE_MUTATIONS: &[(&str, &str)] = &[
        ("POST", ADMIN_SHARDS),
        ("PATCH", ADMIN_SHARD_QUORUM_THRESHOLD),
        ("PATCH", ADMIN_SHARD_QUORUM_MODE),
        ("POST", ADMIN_USER_KEYS),
        ("PATCH", ADMIN_USER_ROLE),
        ("PATCH", ADMIN_KEY_SCOPES),
        ("DELETE", ADMIN_KEY),
        ("POST", AUTH_ADMIN_USERS),
        ("DELETE", AUTH_ADMIN_USER),
        ("POST", KEY_ADMIN_GENERATE),
        ("POST", KEY_ADMIN_RELOAD_KEYS),
        ("POST", FEDERATION_PEERS),
        ("POST", FEDERATION_ANCHORS),
        ("DELETE", FEDERATION_PEER),
        ("PUT", FEDERATION_PEER_TRUST),
        ("POST", FEDERATION_IDENTITY_ROTATE),
        ("POST", FEDERATION_SMT_RECONCILE),
        ("POST", FEDERATION_SMT_RECONCILE_V2),
        ("POST", CREDENTIALS),
        ("POST", CREDENTIAL_REVOKE),
    ];

    #[test]
    fn signed_admin_mutation_routes_cover_admin_scope_mutation_routes() {
        assert_eq!(
            SIGNED_ADMIN_MUTATION_ROUTES.len(),
            EXPECTED_ADMIN_SCOPE_MUTATIONS.len(),
            "SIGNED_ADMIN_MUTATION_ROUTES must stay in lockstep with admin-scope mutation routes",
        );

        for (method, path_pattern) in EXPECTED_ADMIN_SCOPE_MUTATIONS {
            let route = SIGNED_ADMIN_MUTATION_ROUTES
                .iter()
                .find(|route| route.method == *method && route.path_pattern == *path_pattern)
                .unwrap_or_else(|| {
                    panic!("missing signed-admin policy for {method} {path_pattern}")
                });
            assert_eq!(
                route.scope, ADMIN_SCOPE,
                "signed-admin policy for {method} {path_pattern} must require ADMIN_SCOPE",
            );
        }

        for route in SIGNED_ADMIN_MUTATION_ROUTES {
            assert!(
                EXPECTED_ADMIN_SCOPE_MUTATIONS
                    .iter()
                    .any(|(method, path_pattern)| {
                        route.method == *method && route.path_pattern == *path_pattern
                    }),
                "unexpected signed-admin policy for {} {}",
                route.method,
                route.path_pattern,
            );
        }
    }

    // ── router-source completeness check ────────────────────────────────────
    //
    // The test above proves SIGNED_ADMIN_MUTATION_ROUTES is internally
    // consistent against a second hand-written list in this same file — it
    // never looks at the actual router source, so a new admin-scope mutation
    // route wired up in `admin_users.rs`/`shards.rs`/`keys/mod.rs`/
    // `federation/api.rs`/`credentials/mod.rs` without a matching table
    // entry would pass both.
    // This scans those files at compile time (`include_str!`) for
    // `.route(<CONST>, ...)` calls using one of the admin-scope path
    // constants above, extracts which mutating HTTP methods (post/patch/
    // put/delete) are registered on that call, and asserts the discovered
    // (method, path) set is EXACTLY `SIGNED_ADMIN_MUTATION_ROUTES` — so both
    // a missing entry and a stale one (route renamed/removed) fail.
    //
    // Deliberately simple line-oriented scanning, not a Rust parser: it only
    // recognises a `.route(` call that opens and closes on one source line.
    // Every admin-scope route across these six files is single-line today
    // (verified) — a route later wrapped onto multiple lines, or expressed
    // as a literal path string instead of one of these named constants,
    // would silently not be found here rather than false-passing. This is a
    // regression guard for the common case, not a substitute for review.

    const MUTATING_METHODS: &[&str] = &["post", "patch", "put", "delete"];

    const ADMIN_SCOPE_PATH_CONSTANTS: &[(&str, &str)] = &[
        ("ADMIN_SHARDS", ADMIN_SHARDS),
        ("ADMIN_SHARD_QUORUM_THRESHOLD", ADMIN_SHARD_QUORUM_THRESHOLD),
        ("ADMIN_SHARD_QUORUM_MODE", ADMIN_SHARD_QUORUM_MODE),
        ("ADMIN_USER_KEYS", ADMIN_USER_KEYS),
        ("ADMIN_USER_ROLE", ADMIN_USER_ROLE),
        ("ADMIN_KEY_SCOPES", ADMIN_KEY_SCOPES),
        ("ADMIN_KEY", ADMIN_KEY),
        ("AUTH_ADMIN_USERS", AUTH_ADMIN_USERS),
        ("AUTH_ADMIN_USER", AUTH_ADMIN_USER),
        ("KEY_ADMIN_GENERATE", KEY_ADMIN_GENERATE),
        ("KEY_ADMIN_RELOAD_KEYS", KEY_ADMIN_RELOAD_KEYS),
        ("FEDERATION_PEERS", FEDERATION_PEERS),
        ("FEDERATION_ANCHORS", FEDERATION_ANCHORS),
        ("FEDERATION_PEER", FEDERATION_PEER),
        ("FEDERATION_PEER_TRUST", FEDERATION_PEER_TRUST),
        ("FEDERATION_SMT_RECONCILE", FEDERATION_SMT_RECONCILE),
        ("FEDERATION_SMT_RECONCILE_V2", FEDERATION_SMT_RECONCILE_V2),
        ("FEDERATION_IDENTITY_ROTATE", FEDERATION_IDENTITY_ROTATE),
        ("CREDENTIALS", CREDENTIALS),
        ("CREDENTIAL_REVOKE", CREDENTIAL_REVOKE),
    ];

    /// Single-line `.route(<ident>, <method-chain>)` occurrences in `source`:
    /// `(path-arg identifier text, mutating methods found on that line)`.
    fn scan_single_line_routes(source: &str) -> Vec<(&str, Vec<&'static str>)> {
        let mut found = Vec::new();
        for line in source.lines() {
            let Some((_, rest)) = line.split_once(".route(") else {
                continue;
            };
            if !rest.contains(')') {
                continue; // spans multiple lines — out of scope for this scan
            }
            let Some((path_arg, chain)) = rest.split_once(',') else {
                continue;
            };
            let methods: Vec<&'static str> = MUTATING_METHODS
                .iter()
                .copied()
                .filter(|m| chain.contains(&format!("{m}(")))
                .collect();
            if !methods.is_empty() {
                found.push((path_arg.trim(), methods));
            }
        }
        found
    }

    #[test]
    fn signed_admin_mutation_routes_match_the_actual_router_source() {
        let sources: &[(&str, &str)] = &[
            ("admin_users.rs", include_str!("admin_users.rs")),
            ("shards.rs", include_str!("shards.rs")),
            ("keys/mod.rs", include_str!("keys/mod.rs")),
            ("user_auth/mod.rs", include_str!("user_auth/mod.rs")),
            ("federation/api.rs", include_str!("../federation/api.rs")),
            ("credentials/mod.rs", include_str!("credentials/mod.rs")),
        ];

        let mut discovered: std::collections::HashSet<(&str, &str)> =
            std::collections::HashSet::new();
        for (file, source) in sources {
            for (ident, methods) in scan_single_line_routes(source) {
                let Some(&(_, path_value)) = ADMIN_SCOPE_PATH_CONSTANTS
                    .iter()
                    .find(|(name, _)| *name == ident)
                else {
                    continue; // not one of the admin-scope constants
                };
                for method in methods {
                    let http_method = match method {
                        "post" => "POST",
                        "patch" => "PATCH",
                        "put" => "PUT",
                        "delete" => "DELETE",
                        _ => unreachable!(),
                    };
                    assert!(
                        discovered.insert((http_method, path_value)),
                        "duplicate route registration found while scanning {file} for {ident}",
                    );
                }
            }
        }

        for route in SIGNED_ADMIN_MUTATION_ROUTES {
            assert!(
                discovered.remove(&(route.method, route.path_pattern)),
                "SIGNED_ADMIN_MUTATION_ROUTES declares {} {} but no matching single-line \
                 `.route(...)` call was found in the scanned router source — table entry \
                 is stale (route renamed/removed) or was never real",
                route.method,
                route.path_pattern,
            );
        }
        assert!(
            discovered.is_empty(),
            "found admin-scope mutation route(s) not declared in \
             SIGNED_ADMIN_MUTATION_ROUTES: {discovered:?} — a new sensitive route was \
             wired up without registering its ADR-0036 signed-envelope policy",
        );
    }
}
