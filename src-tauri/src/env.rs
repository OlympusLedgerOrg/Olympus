//! Canonical parsing for process environment mode.
//!
//! `OLYMPUS_ENV` controls production-only fail-closed gates. Treat an
//! explicitly malformed value as production rather than silently weakening
//! startup, artifact, CORS, or verifier policy.
//!
//! The one exception is the build-time [`ReleaseChannel`]: a `preview` build
//! resolves an *absent or unparseable* `OLYMPUS_ENV` to the distinct
//! [`EnvironmentMode::Preview`] mode instead of production. Preview may start
//! without the three production secrets so a downloaded installer can be
//! double-clicked, but it is **not** development: every security gate that
//! development relaxes (dev key derivation from the `node_dev_seed`
//! development seed, signed-admin enforcement, unverified Rekor receipts, trust
//! fallback) stays enforced. Only an explicit `development`/`dev`/`test`
//! value relaxes those gates, on every channel. An **explicit**
//! `OLYMPUS_ENV=production` is production on every channel.

/// Which release channel this binary was built for, stamped by `build.rs` from
/// `OLYMPUS_RELEASE_CHANNEL` (docs/archive/preview-release-channel.md §D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseChannel {
    /// Every ordinary build, every CI job, and every `v*` production tag.
    Stable,
    /// Publicly downloadable preview builds, produced by
    /// `.github/workflows/tauri-preview.yml`.
    Preview,
}

impl ReleaseChannel {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            ReleaseChannel::Stable => "stable",
            ReleaseChannel::Preview => "preview",
        }
    }

    /// What an absent, empty, non-Unicode, or unrecognised `OLYMPUS_ENV`
    /// resolves to on this channel.
    ///
    /// `Stable` keeps the historical fail-closed answer: no environment means
    /// production, so a misconfigured deployment refuses to start rather than
    /// quietly running with development gates disabled.
    ///
    /// `Preview` resolves to the distinct preview mode. A preview installer
    /// is downloaded and double-clicked by people who will never set an
    /// environment variable, and under the stable default that process
    /// `exit(2)`s at the three-secret preflight before Axum binds — no window,
    /// no error surface. Preview therefore waives only the *presence*
    /// requirement for those secrets at preflight; it does not become
    /// development. Dev key derivation from the development seed,
    /// signed-admin relaxation, unverified Rekor receipts and trust fallback
    /// all remain production-enforced (see
    /// [`EnvironmentMode::enforces_production_gates`]), and features whose
    /// keys were not provisioned fail closed per-feature (503 / startup
    /// error) instead of deriving a development substitute. An operator who
    /// sets `OLYMPUS_ENV=production` on a preview build gets exactly the
    /// stable production gates, including the secret-presence preflight.
    const fn default_mode(self) -> EnvironmentMode {
        match self {
            ReleaseChannel::Stable => EnvironmentMode::Production,
            ReleaseChannel::Preview => EnvironmentMode::Preview,
        }
    }
}

/// Build-time channel name. `build.rs` validates it is exactly `stable` or
/// `preview` before stamping, so the fallback arm in [`release_channel`] is
/// unreachable in practice — it exists so that any future drift resolves
/// toward the fail-closed channel rather than away from it.
pub(crate) const RELEASE_CHANNEL_NAME: &str = env!("OLYMPUS_RELEASE_CHANNEL");

/// Which preview this binary is (e.g. `preview-v0.10.0-rc.1`), or empty on
/// `stable` and on unlabelled preview builds from `workflow_dispatch`.
pub(crate) const PREVIEW_TAG: &str = env!("OLYMPUS_PREVIEW_TAG");

pub(crate) fn release_channel() -> ReleaseChannel {
    match RELEASE_CHANNEL_NAME {
        "preview" => ReleaseChannel::Preview,
        _ => ReleaseChannel::Stable,
    }
}

/// The canonical runtime environment mode, resolved once from the build-time
/// release channel and `OLYMPUS_ENV`. Every preflight and runtime gate must
/// key off this one classifier — the historical split (channel-blind
/// preflight treating preview-unset as production while runtime
/// `is_production()` treated it as development) is what this type removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvironmentMode {
    /// Explicit `production`/`prod` on any channel, or absent/unrecognised
    /// on the stable channel. All production gates, including the
    /// secret-presence preflight.
    Production,
    /// Absent/empty/unrecognised `OLYMPUS_ENV` on the preview channel only.
    /// Starts without production secrets; every other production gate is
    /// enforced and development fallbacks are refused.
    Preview,
    /// Explicit `development`/`dev`. The only mode that enables development
    /// conveniences (Vite CORS origins, recovery-token echo, dev signing-key
    /// bootstrap) in addition to development fallbacks.
    Development,
    /// Explicit `test`. Development fallbacks are allowed (fixtures derive
    /// keys, unverified receipts may be stored) but development conveniences
    /// keyed on [`is_development`] stay off.
    Test,
}

impl EnvironmentMode {
    /// True when production security gates are enforced. Only explicit
    /// development/test relaxes them; preview never does.
    pub(crate) const fn enforces_production_gates(self) -> bool {
        matches!(self, EnvironmentMode::Production | EnvironmentMode::Preview)
    }

    /// True when development fallbacks (credential/redaction/ingest/blind
    /// keys derived from the `node_dev_seed` development seed, unverified
    /// Rekor receipts, trust fallback) may be used. Explicit development/test
    /// only — never preview, never an absent or unrecognised value.
    pub(crate) const fn allows_development_fallbacks(self) -> bool {
        matches!(self, EnvironmentMode::Development | EnvironmentMode::Test)
    }
}

/// Resolve the canonical mode for this process.
pub(crate) fn environment_mode() -> EnvironmentMode {
    environment_mode_on(release_channel(), normalized_olympus_env())
}

/// [`environment_mode`] with channel and parsed environment injected, so
/// both channels are exercisable from a single ordinary `cargo test` run.
fn environment_mode_on(channel: ReleaseChannel, env: OlympusEnv) -> EnvironmentMode {
    match env {
        OlympusEnv::Value(ref v) if matches!(v.as_str(), "production" | "prod") => {
            EnvironmentMode::Production
        }
        OlympusEnv::Value(ref v) if matches!(v.as_str(), "development" | "dev") => {
            EnvironmentMode::Development
        }
        OlympusEnv::Value(ref v) if v == "test" => EnvironmentMode::Test,
        OlympusEnv::Unset => channel.default_mode(),
        OlympusEnv::Invalid => {
            tracing::warn!(
                "OLYMPUS_ENV is not valid Unicode; resolving to the {} channel default",
                channel.as_str()
            );
            channel.default_mode()
        }
        OlympusEnv::Value(ref v) if v.is_empty() => channel.default_mode(),
        OlympusEnv::Value(other) => {
            tracing::warn!(
                "unrecognised OLYMPUS_ENV={other:?}; resolving to the {} channel default",
                channel.as_str()
            );
            channel.default_mode()
        }
    }
}

/// Resolve a mode from a raw `OLYMPUS_ENV` value as read through an injected
/// getter (the startup preflight's pure config checks), on an explicit
/// channel. `None` means the variable is absent.
// Only the desktop binary's `startup` module calls this; the library crate
// compiles `env` too and would otherwise flag it as dead code.
#[allow(dead_code)]
pub(crate) fn environment_mode_from_value(
    channel: ReleaseChannel,
    value: Option<&str>,
) -> EnvironmentMode {
    let env = match value {
        None => OlympusEnv::Unset,
        Some(v) => OlympusEnv::Value(v.trim().to_ascii_lowercase()),
    };
    environment_mode_on(channel, env)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OlympusEnv {
    Unset,
    Invalid,
    Value(String),
}

fn normalize_olympus_env(raw: Result<String, std::env::VarError>) -> OlympusEnv {
    match raw {
        Ok(v) => OlympusEnv::Value(v.trim().to_ascii_lowercase()),
        Err(std::env::VarError::NotPresent) => OlympusEnv::Unset,
        Err(std::env::VarError::NotUnicode(_)) => OlympusEnv::Invalid,
    }
}

fn normalized_olympus_env() -> OlympusEnv {
    normalize_olympus_env(std::env::var("OLYMPUS_ENV"))
}

/// True only in full production mode. Preview is deliberately *not*
/// production here: the secret-presence preflight and other
/// production-deployment requirements key off this, while security gates
/// that development relaxes must key off [`enforces_production_gates`] so
/// preview enforces them too. New call sites should prefer the explicit
/// mode predicates over this legacy shorthand.
pub(crate) fn is_production() -> bool {
    environment_mode() == EnvironmentMode::Production
}

/// True when production security gates are enforced (production and
/// preview). This is the predicate for signed-admin enforcement, Rekor
/// receipt verification, trust reconciliation fatality, external-database
/// production rules and similar fail-closed behaviour.
pub(crate) fn enforces_production_gates() -> bool {
    environment_mode().enforces_production_gates()
}

/// True when development fallbacks may be used (explicit development/test
/// only). This is the predicate for dev key derivation and the plaintext
/// dev-secret column.
pub(crate) fn allows_development_fallbacks() -> bool {
    environment_mode().allows_development_fallbacks()
}

/// True only for an explicit development mode.
pub(crate) fn is_development() -> bool {
    matches!(
        normalized_olympus_env(),
        OlympusEnv::Value(v) if matches!(v.as_str(), "development" | "dev")
    )
}

#[cfg(test)]
pub(crate) struct OlympusEnvTestGuard {
    _guard: tokio::sync::MutexGuard<'static, ()>,
    old: Option<String>,
}

#[cfg(test)]
impl Drop for OlympusEnvTestGuard {
    fn drop(&mut self) {
        match self.old.take() {
            Some(v) => std::env::set_var("OLYMPUS_ENV", v),
            None => std::env::remove_var("OLYMPUS_ENV"),
        }
    }
}

#[cfg(test)]
static OLYMPUS_ENV_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) async fn with_olympus_env(value: Option<&str>) -> OlympusEnvTestGuard {
    let guard = OLYMPUS_ENV_TEST_LOCK.lock().await;
    let old = std::env::var("OLYMPUS_ENV").ok();
    match value {
        Some(v) => std::env::set_var("OLYMPUS_ENV", v),
        None => std::env::remove_var("OLYMPUS_ENV"),
    }
    OlympusEnvTestGuard { _guard: guard, old }
}

#[cfg(test)]
mod tests {
    use super::{
        environment_mode_on, is_development, is_production, normalize_olympus_env, release_channel,
        with_olympus_env, EnvironmentMode, OlympusEnv, ReleaseChannel, PREVIEW_TAG,
        RELEASE_CHANNEL_NAME,
    };

    async fn with_env(value: Option<&str>, f: impl FnOnce()) {
        let _env = with_olympus_env(value).await;
        f();
    }

    #[tokio::test]
    async fn unset_env_fails_closed_to_production() {
        with_env(None, || {
            assert!(is_production());
            assert!(!is_development());
        })
        .await;
    }

    #[tokio::test]
    async fn trims_and_accepts_prod_alias() {
        with_env(Some(" production "), || assert!(is_production())).await;
        with_env(Some("prod"), || assert!(is_production())).await;
    }

    #[tokio::test]
    async fn explicit_development_is_development() {
        with_env(Some(" development "), || {
            assert!(!is_production());
            assert!(is_development());
        })
        .await;
    }

    #[tokio::test]
    async fn unknown_or_empty_env_fails_closed() {
        with_env(Some(""), || assert!(is_production())).await;
        with_env(Some("staging"), || assert!(is_production())).await;
    }

    #[test]
    fn non_unicode_env_fails_closed() {
        let raw = Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
            "not-valid-for-olympus",
        )));
        assert_eq!(normalize_olympus_env(raw), OlympusEnv::Invalid);
    }

    // ── Release channel (docs/archive/preview-release-channel.md §9) ──────────

    /// T3: the channel stamp defaults to `stable`, so an ordinary developer
    /// build and every `v*` tag build keep the historical fail-closed default.
    /// If this fails, `OLYMPUS_RELEASE_CHANNEL` leaked into a build that should
    /// not have it — which would silently disable the production secret gates.
    #[test]
    fn release_channel_defaults_to_stable() {
        assert_eq!(
            RELEASE_CHANNEL_NAME, "stable",
            "this build was stamped with OLYMPUS_RELEASE_CHANNEL={RELEASE_CHANNEL_NAME:?}; \
             only .github/workflows/tauri-preview.yml may set it"
        );
        assert_eq!(release_channel(), ReleaseChannel::Stable);
        assert!(
            PREVIEW_TAG.is_empty(),
            "a stable build must carry no preview tag, got {PREVIEW_TAG:?}"
        );
    }

    /// T2 / hard constraint: an **explicit** `OLYMPUS_ENV=production` is
    /// production on the preview channel too, so an operator who asks for
    /// production gets every production gate in `startup::run_preflight_checks`
    /// including the secret-presence preflight preview mode waives.
    #[test]
    fn preview_channel_keeps_explicit_production_production() {
        for value in ["production", "prod"] {
            assert_eq!(
                environment_mode_on(ReleaseChannel::Preview, OlympusEnv::Value(value.to_owned())),
                EnvironmentMode::Production,
                "OLYMPUS_ENV={value} must stay production on the preview channel"
            );
        }
    }

    /// The whole point of the channel: with no environment at all, a preview
    /// build starts instead of exiting 2 at the three-secret gate — but it
    /// resolves to the distinct preview mode, never development. Production
    /// gates stay enforced and development fallbacks stay refused; only the
    /// secret-presence preflight is waived (asserted in startup tests).
    #[test]
    fn preview_channel_defaults_to_preview_mode_not_development() {
        for env in [
            OlympusEnv::Unset,
            OlympusEnv::Value(String::new()),
            OlympusEnv::Invalid,
            OlympusEnv::Value("staging".to_owned()),
        ] {
            let mode = environment_mode_on(ReleaseChannel::Preview, env.clone());
            assert_eq!(mode, EnvironmentMode::Preview, "preview + {env:?}");
            assert!(
                mode.enforces_production_gates(),
                "preview must enforce production gates ({env:?})"
            );
            assert!(
                !mode.allows_development_fallbacks(),
                "preview must refuse development fallbacks ({env:?})"
            );
        }
    }

    /// Explicit development/test relaxes gates on both channels; nothing
    /// else does. This is the matrix every gate predicate derives from.
    #[test]
    fn only_explicit_development_or_test_relaxes_gates() {
        for channel in [ReleaseChannel::Stable, ReleaseChannel::Preview] {
            for (value, mode) in [
                ("development", EnvironmentMode::Development),
                ("dev", EnvironmentMode::Development),
                ("test", EnvironmentMode::Test),
            ] {
                let resolved = environment_mode_on(channel, OlympusEnv::Value(value.to_owned()));
                assert_eq!(resolved, mode, "{channel:?} + {value}");
                assert!(!resolved.enforces_production_gates());
                assert!(resolved.allows_development_fallbacks());
            }
        }
    }

    /// The stable channel's defaults are untouched — asserted against
    /// `environment_mode_on` directly so this holds regardless of how the
    /// running test binary happened to be stamped.
    #[test]
    fn stable_channel_defaults_are_unchanged() {
        for env in [
            OlympusEnv::Unset,
            OlympusEnv::Invalid,
            OlympusEnv::Value(String::new()),
            OlympusEnv::Value("staging".to_owned()),
            OlympusEnv::Value("production".to_owned()),
            OlympusEnv::Value("prod".to_owned()),
        ] {
            let mode = environment_mode_on(ReleaseChannel::Stable, env.clone());
            assert_eq!(mode, EnvironmentMode::Production, "stable + {env:?}");
            assert!(mode.enforces_production_gates());
            assert!(!mode.allows_development_fallbacks());
        }
    }

    /// A preview build with no environment is neither production nor
    /// development: the secret-presence preflight lifts so the app starts,
    /// development conveniences (Vite dev CORS origins in `server/mod.rs`,
    /// the recovery-token echo in `api/user_auth/recovery.rs`) stay off, and
    /// production gates stay enforced.
    #[tokio::test]
    async fn unset_env_is_not_development_on_any_channel() {
        with_env(None, || {
            assert!(!is_development());
        })
        .await;
        assert_eq!(
            environment_mode_on(ReleaseChannel::Preview, OlympusEnv::Unset),
            EnvironmentMode::Preview
        );
    }
}
