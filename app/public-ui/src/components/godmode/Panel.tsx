// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useId, type ReactNode } from "react";
import type { Feed, Missing } from "../../lib/nodeConsole";
import { age } from "./format";

const MISSING: Record<Missing, string> = {
  forbidden: "This session may not read this. It needs an admin account.",
  absent: "Not included in this build.",
  limited: "The request limit was reached. This retries within a minute.",
  failed: "Could not be read.",
};

/** Renders a reading, or says plainly why there is none. */
export function Reading<T>({
  feed,
  now,
  children,
}: {
  feed: Feed<T>;
  now: number;
  children: (data: T) => ReactNode;
}) {
  if (feed.state === "loading") return <p className="gm-note">Reading…</p>;
  if (feed.state === "missing") {
    return (
      <p className="gm-note" data-tone={feed.kind === "absent" ? undefined : "warn"}>
        {MISSING[feed.kind]}
        {feed.kind === "failed" && <span className="gm-reason"> {feed.reason}</span>}
      </p>
    );
  }
  return (
    <>
      {feed.state === "stale" && (
        <p className="gm-note" data-tone="warn">
          Last read {age(feed.at, now)}. It may have changed.
        </p>
      )}
      <div className={feed.state === "stale" ? "gm-old" : undefined}>{children(feed.data)}</div>
    </>
  );
}

export function Panel({
  title,
  size,
  id: anchor,
  action,
  children,
}: {
  title: string;
  /** Its place in the console grid (godmode.css). Unset inside the side column. */
  size?: "full" | "main" | "side" | "chart" | "middle" | "half";
  /** Fragment target, for a link from elsewhere on the page. */
  id?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className="gm-panel" id={anchor} data-size={size} aria-labelledby={id}>
      <header>
        <h2 id={id}>{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}

/** Label and value pairs. */
export function Facts({ rows }: { rows: [label: string, value: ReactNode][] }) {
  return (
    <dl className="gm-facts">
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
