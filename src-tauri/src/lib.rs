pub mod anchoring;
pub mod api;
pub mod bootstrap;
pub mod db;
pub(crate) mod env;

/// Whether the process enforces production security gates (production and
/// preview; only explicit development/test relaxes them). Shared with the
/// headless binary, which must refuse those modes until it implements the
/// desktop production preflight.
pub fn requires_production_preflight() -> bool {
    env::enforces_production_gates()
}
#[cfg(feature = "federation")]
pub mod federation;
pub mod ingest_provenance;
pub mod integrity;
pub(crate) mod keychain_service;
pub mod mmd;
pub mod quorum;
pub mod routes;
pub mod server;
pub mod smt;
pub mod state;
pub mod trust;
pub mod zk;
