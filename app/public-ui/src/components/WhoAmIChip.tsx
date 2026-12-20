/// Small header chip showing the operator's current API-key scopes +
/// a short BLAKE3 fingerprint of the key. Closes the "users can't see
/// what they have / what an endpoint requires" gap.
///
/// Derives identity + effective scopes from the session key (admin key if
/// held, else the ordinary API key) via `GET /auth/whoami`. Every signed-in
/// operator sees their scopes — a read-only first user must be able to see
/// *why* ingest refuses, not just admins.
import { getStoredAdminKey, getStoredApiKey } from "../lib/storage";
import { errStatus, useWhoAmI } from "../hooks/useWhoAmI";

const WhoAmIChip: React.FC = () => {
  // Shared with Layout's GODMODE entry: with no operator key held (the
  // normal state after a desktop restart) both read the same answer.
  const query = useWhoAmI(getStoredAdminKey() ? "admin" : "session");
  // A refetch the server refused keeps the old data in the cache; show
  // only a current answer, so the chip and GODMODE never disagree.
  const identity = query.status === "success" ? query.data : null;
  // The endpoint may not yet exist on the server — render a "scopes
  // unknown" chip rather than disappearing entirely, so the operator
  // still gets a hint that a key is configured.
  const status = query.isError ? errStatus(query.error) : null;
  const missingEndpoint = status === 404 || status === 501;

  // No session key at all → render nothing (Layout doesn't reserve
  // space for us).
  if (!getStoredAdminKey() && !getStoredApiKey()) {
    return null;
  }

  const label = identity?.scopes?.length
    ? `${identity.role ? `${identity.role} · ` : ""}${identity.scopes.join(" ")}`
    : missingEndpoint
      ? "scopes unknown"
      : "loading…";
  const fp = identity?.key_fingerprint ?? "•••";
  const isAdmin = identity?.scopes?.includes("admin");

  return (
    <div
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.4rem",
        fontFamily: "var(--font-terminal)",
        fontSize: "0.55rem",
        letterSpacing: "0.06em",
        color: isAdmin ? "#ccffcc" : "rgba(0,255,65,0.7)",
        border: "1px solid rgba(0,255,65,0.18)",
        padding: "0.18rem 0.5rem",
        background: "rgba(0,255,65,0.04)",
      }}
      title={
        identity?.user_id
          ? `${identity.email ?? identity.user_id} · ${label}`
          : `key fingerprint ${fp} · ${label}`
      }
    >
      <span style={{ opacity: 0.7 }}>OP•{fp.slice(0, 6)}</span>
      <span>·</span>
      <span>{label}</span>
    </div>
  );
};

export default WhoAmIChip;
