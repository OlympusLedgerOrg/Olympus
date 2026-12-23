import { useEffect, useState } from "react";
import { clearRecentVerifications, getRecentVerifications } from "../lib/storage";
import type { RecentVerificationEntry } from "../lib/types";
import { shortRoot } from "../lib/verdictCopy";

const SHOWN = 6;

/** A stored verdict is what was said then. VALID needs the anchor it was said under. */
function chip(entry: RecentVerificationEntry): { word: string; tone: string; basis: string } {
  switch (entry.verdict) {
    case "verified":
      return entry.anchor
        ? { word: "VALID", tone: "ok", basis: `checkpoint ${shortRoot(entry.anchor)}` }
        : { word: "CHECK AGAIN", tone: "neutral", basis: "checkpoint not saved" };
    case "failed":
      return { word: "INVALID", tone: "err", basis: "failed its check" };
    case "pending":
      return { word: "UNANCHORED", tone: "warn", basis: "no signed checkpoint then" };
    default:
      return { word: "NOT FOUND", tone: "neutral", basis: "not in this ledger then" };
  }
}

interface RecentVerificationsProps {
  onSelect?: (entry: RecentVerificationEntry) => void;
}

function relativeTime(ts: number): string {
  const diff = Date.now() - ts;
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export default function RecentVerifications({ onSelect }: RecentVerificationsProps) {
  const [entries, setEntries] = useState<RecentVerificationEntry[]>(() => getRecentVerifications());

  useEffect(() => {
    const refresh = () => setEntries(getRecentVerifications());
    window.addEventListener("storage", refresh);
    window.addEventListener("focus", refresh);
    return () => {
      window.removeEventListener("storage", refresh);
      window.removeEventListener("focus", refresh);
    };
  }, []);

  const failed = entries.filter((e) => e.verdict === "failed").length;

  return (
    <section className="side-panel recent-panel" aria-label="Recent activity">
      <header>
        <h2>Recent activity</h2>
        {entries.length > 0 && (
          <button
            type="button"
            className="ods-btn-ghost"
            onClick={() => {
              clearRecentVerifications();
              setEntries([]);
            }}
          >
            CLEAR
          </button>
        )}
      </header>

      {entries.length === 0 ? (
        <p className="recent-empty">No checks saved on this device yet.</p>
      ) : (
        <>
          {entries.slice(0, SHOWN).map((entry) => {
            const { word, tone, basis } = chip(entry);
            return (
              <button
                key={entry.hash + entry.timestamp}
                type="button"
                className="recent-row"
                onClick={() => onSelect?.(entry)}
              >
                <span className="recent-what">
                  <code>{shortRoot(entry.hash)}</code>
                  <small>
                    {relativeTime(entry.timestamp)} · {basis}
                  </small>
                </span>
                <span className="ods-pill" data-tone={tone}>
                  {word}
                </span>
              </button>
            );
          })}
          <dl className="recent-totals">
            <div>
              <dt>Saved checks</dt>
              <dd>{entries.length}</dd>
            </div>
            <div>
              <dt>Failed</dt>
              <dd>{failed}</dd>
            </div>
            <div>
              <dt>Last check</dt>
              <dd>{relativeTime(entries[0].timestamp)}</dd>
            </div>
          </dl>
        </>
      )}
    </section>
  );
}
