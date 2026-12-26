import { Suspense, lazy } from "react";
import { Link, useLocation } from "react-router-dom";
import { motion } from "framer-motion";
import GlyphRain from "./GlyphRain";
import CrtOverlay from "./CrtOverlay";
import GlitchMentorPopups from "./GlitchMentorPopups";
import SkinSelector from "./SkinSelector";
import WhoAmIChip from "./WhoAmIChip";
import { useSkin } from "../skins/SkinContext";
import { hasStoredAdminKey } from "../lib/storage";
import { useReleaseChannel } from "../hooks/useReleaseChannel";
import { isConfirmedAdmin, useWhoAmI } from "../hooks/useWhoAmI";

// SkylineBackdrop is the biggest paint surface in the app (parallax,
// per-cell window grid animations, neon-smiley drop-shadow stack). It
// is opt-in via skin.effects.showSkyscraperBackdrop and dynamically
// imported so users who never flip it on don't even download the
// component bundle.
const SkylineBackdrop = lazy(() => import("./SkylineBackdrop"));

const PRE_V1_NOTICE =
  "PRE-V1 / AS-IS: development databases are disposable; records committed before v1 are not permanent public-interest records across the v1 boundary.";

// Shown in addition to PRE_V1_NOTICE on preview builds. A preview build
// starts without production secrets but enforces the production security
// gates and refuses development fallbacks (src-tauri/src/env.rs); its
// installers are unsigned — a stronger claim
// than "pre-v1" that needs saying separately. (Previews were also once built
// from a development Groth16 trusted setup; ADR-0045 retired that.) See
// docs/reference/release-channels.md.
const PREVIEW_NOTICE =
  "PREVIEW BUILD — NOT FOR PRODUCTION USE: this unsigned build starts without production secrets, features without provisioned keys stay disabled, and its records are disposable. Do not use it to record evidence you intend to rely on.";

export default function Layout({ children }: { children: React.ReactNode }) {
  const location = useLocation();
  const { skin } = useSkin();
  const fx = skin.effects ?? {};
  // Preview builds carry an extra, stronger notice inside the pre-v1 banner.
  // `isPreview` is false until /health positively reports the preview channel,
  // so a slow probe under-claims rather than mislabelling a preview build.
  const { info: releaseInfo, isPreview } = useReleaseChannel();
  // ⚠ Audit L-UI-5: client-side route gating is UX-only, not a security
  // boundary. Hiding the USERS/SBTs/GODMODE nav entries before key entry
  // is a convenience; a user who pastes an admin-scoped path directly into
  // the address bar will reach the page, and protection comes entirely from
  // the backend's per-route scope check (Axum middleware/auth.rs). Never
  // treat `canManageKeys` as authoritative — if you need to gate behaviour,
  // use the backend's response, not this flag.
  const canManageKeys = hasStoredAdminKey();
  // GODMODE opens with the session key alone (GodmodePage never sends the
  // operator recovery key), so it shows once the server has confirmed that
  // key as admin — the same /auth/whoami answer behind WhoAmIChip. That key
  // is restored from the OS keychain after a restart, which the in-memory
  // operator key is not. Hidden while unknown, after the key is cleared or
  // replaced, and when the server refuses it. Same L-UI-5 caveat as above.
  const session = useWhoAmI("session");
  const canOpenGodmode = isConfirmedAdmin(session);
  // An admin reaches KEYS, USERS and SBTs from GODMODE's Access panel, so the
  // header leaves them out. Without GODMODE there is no Access panel, so they
  // stay here: KEYS is where a non-admin reads their own key. Held back during
  // the first whoami request so an admin's header does not flash them.
  const showKeyLinks = !canOpenGodmode && !session.isLoading;

  // The operator console is a dashboard; every other page is a reading column.
  const contentWidth = location.pathname === "/admin/godmode" ? "110rem" : "1100px";

  return (
    <div
      className="ods-page"
      style={{
        fontFamily: "var(--font-terminal)",
        position: "relative",
        overflowX: "hidden",
      }}
    >
      {fx.showSkyscraperBackdrop && (
        <Suspense fallback={null}>
          <SkylineBackdrop />
        </Suspense>
      )}
      {fx.showScanlines && <CrtOverlay />}
      {fx.showGlitchMentor && <GlitchMentorPopups />}
      {skin.id === "glitch" && <GlyphRain active />}
      {/* Header */}
      <header
        style={{
          padding: "1.1rem 2rem",
          borderBottom: "1px solid var(--border-2)",
          background: "var(--bg-1)",
          position: "relative",
          zIndex: 10,
        }}
      >
        <div
          style={{
            maxWidth: contentWidth,
            margin: "0 auto",
            display: "flex",
            flexWrap: "wrap",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "0.75rem",
          }}
        >
          <Link
            to="/"
            title="OLYMPUS_PROTOCØL"
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.85rem",
              textDecoration: "none",
              color: "var(--fg-1)",
            }}
          >
            <span
              style={{
                fontSize: "1.3rem",
                color: "var(--danger)",
                fontFamily: "var(--font-logo)",
              }}
            >
              [ø]
            </span>
            <span
              style={{
                letterSpacing: "0.32em",
                fontSize: "0.78rem",
                fontFamily: "var(--font-logo)",
              }}
            >
              OLYMPUS_PROTOCØL
            </span>
          </Link>

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: "0.75rem 1.25rem",
            }}
          >
            <nav
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: "0.5rem 1.5rem",
              }}
            >
              {[
                { to: "/verify", label: "VERIFY" },
                ...(showKeyLinks ? [{ to: "/keys", label: "KEYS" }] : []),
                ...(showKeyLinks && canManageKeys
                  ? [
                      { to: "/admin/users", label: "USERS" },
                      { to: "/credentials", label: "SBTs" },
                    ]
                  : []),
                ...(canOpenGodmode ? [{ to: "/admin/godmode", label: "GODMODE" }] : []),
              ].map(({ to, label }) => {
                const active = location.pathname === to;
                // GODMODE is outlined in the danger colour so an admin can
                // spot it in the bar.
                const godmode = to === "/admin/godmode";
                return (
                  <Link
                    key={to}
                    to={to}
                    style={{
                      fontSize: "0.62rem",
                      letterSpacing: "0.1em",
                      textDecoration: "none",
                      color: active
                        ? "var(--accent)"
                        : godmode
                          ? "var(--danger)"
                          : "var(--fg-muted)",
                      textShadow: active ? "var(--text-glow)" : "none",
                      transition: "all 0.15s",
                      ...(godmode && {
                        border: "1px solid currentColor",
                        padding: "0.15rem 0.45rem",
                        fontWeight: 700,
                      }),
                    }}
                  >
                    {label}
                  </Link>
                );
              })}
            </nav>

            <SkinSelector />

            <WhoAmIChip />

            <div
              style={{
                color: "var(--danger)",
                fontSize: "0.55rem",
                animation: skin.id === "glitch" ? "flicker 2.4s infinite" : "none",
                letterSpacing: "0.08em",
              }}
            >
              ● ENCRYPTED
            </div>
          </div>
        </div>
      </header>

      <section
        aria-label="Pre-v1 data durability notice"
        role="status"
        style={{
          borderBottom: "1px solid color-mix(in srgb, var(--warn) 28%, transparent)",
          background: "color-mix(in srgb, var(--warn) 8%, transparent)",
          color: "var(--warn)",
          position: "relative",
          zIndex: 9,
        }}
      >
        <div
          style={{
            maxWidth: contentWidth,
            margin: "0 auto",
            padding: "0.55rem 1.75rem",
            fontFamily: "var(--font-ui-cyber)",
            fontSize: "0.62rem",
            letterSpacing: "0.04em",
            lineHeight: 1.5,
            overflowWrap: "anywhere",
          }}
        >
          {PRE_V1_NOTICE}
          {isPreview && (
            <div
              data-testid="preview-channel-notice"
              style={{
                marginTop: "0.4rem",
                paddingTop: "0.4rem",
                borderTop: "1px solid color-mix(in srgb, var(--warn) 25%, transparent)",
                fontWeight: 700,
              }}
            >
              {PREVIEW_NOTICE}
              {releaseInfo?.preview_tag ? ` (${releaseInfo.preview_tag})` : ""}
            </div>
          )}
        </div>
      </section>

      {/* Main */}
      <main
        style={{
          maxWidth: contentWidth,
          margin: "0 auto",
          padding: "3rem 1.75rem 5rem",
          position: "relative",
          zIndex: 2,
        }}
      >
        <motion.div
          key={location.pathname}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: "easeOut" }}
        >
          {children}
        </motion.div>
      </main>

      <footer
        style={{
          padding: "1.5rem",
          borderTop: "1px solid var(--border-2)",
          textAlign: "center",
          fontSize: "0.55rem",
          opacity: 0.4,
          letterSpacing: "0.1em",
          position: "relative",
          zIndex: 2,
        }}
      >
        © 2024–2026 OLYMPUS_PROTOCØL // PROJECT_MAYHEM // NO_TRUST_REQUIRED
      </footer>
    </div>
  );
}
