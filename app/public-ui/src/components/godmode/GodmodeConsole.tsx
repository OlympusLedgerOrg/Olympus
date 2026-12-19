// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The operator console. Renders a snapshot; performs no request and no action. */
import type { ReactNode } from "react";
import {
  deriveAttention,
  deriveOverall,
  deriveUptime,
  type ConsoleSnapshot,
  type Overall,
  type Severity,
} from "../../lib/nodeConsole";
import { deriveStages, type Tone } from "./evidence";
import { age, dateTime, duration } from "./format";
import Heartbeat from "./Heartbeat";
import { Panel } from "./Panel";
import {
  AccessPanel,
  FederationPanel,
  KeysPanel,
  ShardsPanel,
  StoragePanel,
  TimestampsPanel,
} from "./panels";
import "./godmode.css";

const OVERALL: Record<Overall, { label: string; tone: Tone }> = {
  nominal: { label: "All systems nominal", tone: "ok" },
  attention: { label: "Needs attention", tone: "warn" },
  critical: { label: "Critical", tone: "err" },
  unknown: { label: "Status unknown", tone: "neutral" },
};
const SEVERITY: Record<Severity, { label: string; tone: Tone }> = {
  critical: { label: "Critical", tone: "err" },
  warning: { label: "Warning", tone: "warn" },
  info: { label: "Info", tone: "neutral" },
};

function UptimeFigure({ snapshot, now }: { snapshot: ConsoleSnapshot; now: number }) {
  const uptime = deriveUptime(snapshot.pulses, now);
  const [figure, note] =
    uptime.state === "live"
      ? [duration(uptime.seconds), `Running since ${dateTime(uptime.startedAt)}`]
      : uptime.state === "lost"
        ? ["No signal", `Uptime was last reported ${age(uptime.lastSeenAt, now)}`]
        : ["Unknown", "The server has not reported its uptime"];
  return (
    <div className="gm-uptime" data-state={uptime.state}>
      <h2>Node uptime</h2>
      <p className="gm-figure">{figure}</p>
      <p className="gm-note">{note}</p>
    </div>
  );
}

export default function GodmodeConsole({
  snapshot,
  now,
  actions,
}: {
  snapshot: ConsoleSnapshot;
  now: number;
  actions?: ReactNode;
}) {
  const overall = OVERALL[deriveOverall(snapshot, now)];
  const attention = deriveAttention(snapshot, now);
  const props = { snapshot, now };
  return (
    <div className="gm">
      <header className="gm-head">
        <div>
          <h1>
            GODMODE <span>{"// OPERATOR"}</span>
          </h1>
          <p>Live view of this node. Read only: nothing here changes the ledger, keys or peers.</p>
        </div>
        <div className="gm-actions">
          <p role="status" className="gm-overall" data-tone={overall.tone}>
            {overall.label}
          </p>
          {actions}
        </div>
      </header>

      <section className="gm-panel gm-hero" aria-label="Node health">
        <UptimeFigure {...props} />
        <Heartbeat pulses={snapshot.pulses} />
      </section>

      <Panel title="Attention" wide>
        {attention.length > 0 ? (
          <ul className="gm-list">
            {attention.map((a) => (
              <li key={a.id}>
                <div>
                  <strong>{a.title}</strong>
                  <small>{a.detail}</small>
                </div>
                <span className="ods-pill" data-tone={SEVERITY[a.severity].tone}>
                  {SEVERITY[a.severity].label}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="gm-note">
            {overall.tone === "ok" ? "Nothing needs attention." : "Waiting for the first readings."}
            {snapshot.federation.state === "missing" &&
              snapshot.federation.kind === "absent" &&
              " Federation is not in this build, so it was not checked."}
          </p>
        )}
      </Panel>

      <Panel title="From record to public evidence" wide>
        <ol className="gm-stages">
          {deriveStages(snapshot).map((stage) => (
            <li key={stage.title} data-tone={stage.tone}>
              <h3>{stage.title}</h3>
              <span className="ods-pill" data-tone={stage.tone}>
                {stage.label}
              </span>
              <p>{stage.note}</p>
            </li>
          ))}
        </ol>
      </Panel>

      <ShardsPanel {...props} />
      <TimestampsPanel {...props} />
      <KeysPanel {...props} />
      <StoragePanel {...props} />
      <FederationPanel {...props} />
      <AccessPanel {...props} />
    </div>
  );
}
