/// One-shot modal that surfaces the bootstrap-generated system API key
/// on first launch.  Calls the Tauri command
/// `take_initial_secrets` exactly once at mount; if it returns a non-null
/// payload the modal renders.  On dismiss the modal saves the operator's
/// acknowledgement to localStorage so it never reappears, even if the
/// backend command (incorrectly) returns the same secret twice.
///
/// Backend wiring: see src-tauri/src/main.rs (take_initial_secrets +
/// InitialSecretsState) and src-tauri/src/bootstrap.rs (FreshlyGenerated).
import { useEffect, useState } from "react";
import { getStoredApiKey, setStoredApiKey } from "../lib/storage";
import { tauriInvoke } from "../lib/api";

type InitialSecrets = {
  system_api_key: string | null;
};

/** `kept`: a key was already held, so the bootstrap key was not loaded. */
type SessionUse = "loaded" | "kept" | "rejected";

const SESSION_NOTE: Record<SessionUse, string> = {
  loaded:
    "Loaded into this session, so the IngestPage / KEYS pages pick it up automatically. It is held in memory only — never written to disk or browser storage — so reloading or restarting the app clears it. Save an external copy now.",
  kept: "Not loaded into this session: you are already using another API key, and that one stays in use. Save an external copy of this key now.",
  rejected:
    "This key was rejected as malformed and is NOT loaded into the session. Pasting it into an API key field will not help — those fields apply the same check. Generate a replacement key (the expected form is 64 hexadecimal characters, optionally prefixed oly_) before relying on this account.",
};

const SEEN_KEY = "olympus_initial_secrets_seen";

const InitialSecretsModal: React.FC = () => {
  const [secrets, setSecrets] = useState<InitialSecrets | null>(null);
  const [apiCopied, setApiCopied] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  // Operators using password managers that bypass navigator.clipboard
  // (or who copy via select-and-Ctrl+C) won't trip the apiCopied flag.
  // The manual-ack checkbox lets them confirm explicitly so the
  // dismiss button unblocks.
  const [manualAck, setManualAck] = useState(false);
  // What happened to the bootstrap key in this session, so the note under it
  // says "loaded" only when that is true.
  const [sessionUse, setSessionUse] = useState<SessionUse>("loaded");

  useEffect(() => {
    // Skip if the operator already acknowledged on a prior launch — the
    // backend command is one-shot, but during dev we'd remount this
    // component repeatedly and a sticky modal would be irritating.
    if (localStorage.getItem(SEEN_KEY)) return;

    let cancelled = false;
    (async () => {
      try {
        // Tauri 2 IPC via the supported __TAURI_INTERNALS__ path (tauriInvoke
        // returns null in a plain browser, e.g. the Vite dev server).
        const result = await tauriInvoke<InitialSecrets | null>("take_initial_secrets");
        if (cancelled) return;
        if (result?.system_api_key) {
          setSecrets(result);
          // Desktop first-operator setup signs the operator in before this
          // mounts. Replacing that key with this non-admin one would drop
          // their admin session and hide GODMODE until a restart.
          if (getStoredApiKey()) {
            setSessionUse("kept");
            return;
          }
          // This key is only for ordinary API requests. Never place it in
          // the independent operator-admin slot.
          setStoredApiKey(result.system_api_key);
          // setStoredApiKey silently discards a value that fails
          // apiKeyProblem() — it clears the slot and returns void, so a
          // malformed bootstrap key would leave the session unwired while
          // the note below still claimed it was pre-filled. Read back
          // instead of assuming, and downgrade the copy if it didn't take.
          if (!getStoredApiKey()) setSessionUse("rejected");
        }
      } catch (e) {
        // Never blow up the boot path on a UI surfacing failure.
        console.warn("take_initial_secrets failed:", e);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  if (!secrets) return null;

  const dismiss = () => {
    localStorage.setItem(SEEN_KEY, new Date().toISOString());
    setAcknowledged(true);
    // Give the click feedback a beat, then unmount.
    setTimeout(() => setSecrets(null), 200);
  };

  const copy = (value: string) => {
    navigator.clipboard.writeText(value).catch(() => {});
    setApiCopied(true);
    setTimeout(() => setApiCopied(false), 1800);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.92)",
        zIndex: 100,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "2rem",
      }}
    >
      <div
        style={{
          maxWidth: 720,
          width: "100%",
          maxHeight: "90vh",
          overflowY: "auto",
          background: "#000",
          border: "2px solid rgba(0,255,65,0.55)",
          padding: "1.8rem 2rem",
          fontFamily: "var(--font-terminal)",
          color: "#00ff41",
        }}
      >
        <h2
          style={{
            fontFamily: "'Share Tech Mono', monospace",
            fontSize: "1.1rem",
            letterSpacing: "0.16em",
            color: "#ccffcc",
            margin: 0,
            marginBottom: "0.4rem",
          }}
        >
          FIRST LAUNCH — SAVE THIS NOW
        </h2>
        <p
          style={{
            fontSize: "0.7rem",
            color: "rgba(255,200,120,0.85)",
            lineHeight: 1.5,
            marginTop: 0,
          }}
        >
          This secret is shown once. The API key is stored server-side only as a BLAKE3 hash, so it
          cannot be read back from the database. <strong>Copy it now</strong> and keep it somewhere
          safe — treat this dialog as the only copy you will get.
        </p>

        {secrets.system_api_key && (
          <section style={{ marginTop: "1.4rem" }}>
            <div
              style={{
                fontSize: "0.6rem",
                letterSpacing: "0.1em",
                color: "rgba(0,255,65,0.6)",
                marginBottom: "0.4rem",
              }}
            >
              SYSTEM API KEY (NON-ADMIN)
            </div>
            <code
              style={{
                display: "block",
                padding: "0.7rem 0.9rem",
                background: "rgba(0,255,65,0.06)",
                border: "1px solid rgba(0,255,65,0.3)",
                fontSize: "0.78rem",
                wordBreak: "break-all",
                lineHeight: 1.5,
              }}
            >
              {secrets.system_api_key}
            </code>
            <button
              type="button"
              onClick={() => copy(secrets.system_api_key!)}
              style={{
                marginTop: "0.5rem",
                background: apiCopied ? "rgba(0,255,65,0.22)" : "rgba(0,255,65,0.08)",
                border: "1px solid rgba(0,255,65,0.5)",
                color: "#00ff41",
                fontFamily: "var(--font-terminal)",
                fontSize: "0.62rem",
                letterSpacing: "0.08em",
                padding: "0.42rem 0.9rem",
                cursor: "pointer",
              }}
            >
              {apiCopied ? "COPIED ✓" : "COPY"}
            </button>
            <p
              style={{
                fontSize: "0.62rem",
                color: sessionUse === "rejected" ? "rgba(255,190,90,0.9)" : "rgba(0,255,65,0.45)",
                marginTop: "0.5rem",
                lineHeight: 1.4,
              }}
            >
              {SESSION_NOTE[sessionUse]}
            </p>
          </section>
        )}

        {/* Gate the dismiss button so the operator cannot accidentally
            close the dialog without saving the secret. They must either
            press COPY for the key the modal is showing, or explicitly
            tick "I saved it manually" — the latter exists for password
            managers that don't fire navigator.clipboard.writeText. */}
        {(() => {
          const needApi = !!secrets.system_api_key && !apiCopied;
          const blockedByCopy = needApi && !manualAck;
          return (
            <div style={{ marginTop: "1.6rem" }}>
              {needApi && (
                <label
                  style={{
                    display: "block",
                    fontSize: "0.6rem",
                    color: "rgba(255,200,120,0.8)",
                    marginBottom: "0.6rem",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={manualAck}
                    onChange={(e) => setManualAck(e.target.checked)}
                    style={{ accentColor: "#00ff41", marginRight: 6 }}
                  />
                  I copied the key manually (e.g. by selecting + Ctrl+C from the field above).
                </label>
              )}
              <div style={{ display: "flex", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  onClick={dismiss}
                  disabled={acknowledged || blockedByCopy}
                  title={
                    blockedByCopy
                      ? "Copy the shown key (or tick the manual-copy checkbox) before dismissing."
                      : undefined
                  }
                  style={{
                    background: acknowledged
                      ? "rgba(0,255,65,0.18)"
                      : blockedByCopy
                        ? "rgba(255,0,85,0.04)"
                        : "rgba(255,0,85,0.08)",
                    border: `1px solid ${
                      acknowledged
                        ? "rgba(0,255,65,0.5)"
                        : blockedByCopy
                          ? "rgba(255,0,85,0.25)"
                          : "rgba(255,0,85,0.5)"
                    }`,
                    color: acknowledged
                      ? "#00ff41"
                      : blockedByCopy
                        ? "rgba(255,68,119,0.5)"
                        : "#ff4477",
                    fontFamily: "var(--font-terminal)",
                    fontSize: "0.7rem",
                    letterSpacing: "0.1em",
                    padding: "0.6rem 1.4rem",
                    cursor: acknowledged || blockedByCopy ? "not-allowed" : "pointer",
                  }}
                >
                  {acknowledged
                    ? "DISMISSED"
                    : blockedByCopy
                      ? "COPY KEY TO ENABLE"
                      : "I'VE SAVED THE KEY"}
                </button>
              </div>
            </div>
          );
        })()}
      </div>
    </div>
  );
};

export default InitialSecretsModal;
