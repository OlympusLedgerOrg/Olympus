// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Asks the node whether it can reach its OpenTimestamps calendars. The node
 * submits nothing, so an answer says a calendar replied and never that a
 * timestamp is confirmed.
 */
import { useState } from "react";
import {
  ApiError,
  checkCalendars,
  type CalendarReachability,
  type ReachabilityReport,
} from "../../lib/api";
import { parseUtc } from "../../lib/nodeConsole";
import { clockTime, hostOf, millis, plural } from "./format";

const NO_ANSWER: Record<string, string> = {
  timeout: "No answer in time",
  connect: "Could not connect",
};

/** Only a 2xx is a working calendar; a redirect or an error page is something else answering. */
const working = (c: CalendarReachability) =>
  c.http_status !== null && c.http_status >= 200 && c.http_status < 300;

const describe = (c: CalendarReachability) =>
  c.http_status === null
    ? (NO_ANSWER[c.no_answer ?? ""] ?? "No answer")
    : working(c)
      ? `Reachable, ${millis(c.elapsed_ms)}`
      : `Answered with an error (HTTP ${c.http_status.toString()})`;

function conclude({ calendars }: ReachabilityReport): string {
  if (calendars.length === 0) {
    return "No calendar is configured on this node. Set OLYMPUS_ANCHOR_OTS_CALENDARS and restart it.";
  }
  const up = calendars.filter(working).length;
  if (up === calendars.length) {
    return "This node can reach every calendar, so its connection is not what is holding the timestamps up. They are still pending.";
  }
  return up === 0
    ? "This node could not use any calendar. Check its internet connection and firewall."
    : `This node can use ${up.toString()} of ${plural(calendars.length, "calendar")}. Pending timestamps at the others cannot finish until they answer.`;
}

function explain(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 501) return "This build cannot check calendars.";
    if (e.status === 401 || e.status === 403) return "This check needs an admin account.";
    if (e.status === 429) return "The request limit was reached. Try again in a minute.";
  }
  return `The check could not be run: ${e instanceof Error ? e.message : String(e)}`;
}

export default function CalendarCheck({ apiKey }: { apiKey: string }) {
  const [checking, setChecking] = useState(false);
  const [report, setReport] = useState<ReachabilityReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setChecking(true);
    // An earlier answer must not stand in for the one being asked for.
    setReport(null);
    setError(null);
    try {
      setReport(await checkCalendars(apiKey));
    } catch (e) {
      setError(explain(e));
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="gm-check">
      <button type="button" className="gm-cta" disabled={checking} onClick={() => void run()}>
        {checking ? "Checking calendars…" : "Check calendar reachability"}
      </button>
      <div role="status" aria-label="Calendar check">
        {error && <p>{error}</p>}
        {report && (
          <>
            <p>{conclude(report)}</p>
            {report.calendars.length > 0 && (
              <ul>
                {report.calendars.map((c) => (
                  <li key={c.target} data-tone={working(c) ? "ok" : "warn"}>
                    <span>{hostOf(c.target)}</span> {describe(c)}
                  </li>
                ))}
              </ul>
            )}
            <small>
              Checked at {clockTime(parseUtc(report.checked_at))}. Nothing was submitted.
            </small>
          </>
        )}
      </div>
    </div>
  );
}
