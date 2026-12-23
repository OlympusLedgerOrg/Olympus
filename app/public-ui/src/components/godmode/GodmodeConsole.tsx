// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The operator console. Renders a snapshot; performs no request and no action. */
import type { ReactNode } from "react";
import {
  deriveAttention,
  deriveOverall,
  deriveUptime,
  type Attention,
  type ConsoleSnapshot,
  type Overall,
  type Severity,
} from "../../lib/nodeConsole";
import { deriveStages, type Tone } from "./evidence";
import { age, count, dateTime, duration } from "./format";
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
  info: { label: "Info", tone: "info" },
};
const ATTENTION_ID = "gm-attention";

const plural = (n: number, one: string) => `${count(n)} ${n === 1 ? one : `${one}s`}`;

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

function Finding({ item, full }: { item: Attention; full: boolean }) {
  const { label, tone } = SEVERITY[item.severity];
  return (
    <li data-tone={tone}>
      <span className="ods-pill" data-tone={tone}>
        {label}
      </span>
      <div>
        <strong>{item.title}</strong>
        {full ? (
          <dl className="gm-why">
            <div>
              <dt>Why it matters</dt>
              <dd>{item.detail}</dd>
            </div>
            {item.action && (
              <div>
                <dt>What to do</dt>
                <dd>{item.action}</dd>
              </div>
            )}
          </dl>
        ) : (
          <>
            <small>{item.detail}</small>
            {item.action && (
              <small className="gm-next">
                <span>Next:</span> {item.action}
              </small>
            )}
          </>
        )}
      </div>
    </li>
  );
}

/**
 * Above the uptime chart: critical findings in full, then one line for the
 * rest. With nothing to report it is a single line, not an empty card.
 */
function Alerts({
  critical,
  others,
  overall,
  note,
}: {
  critical: Attention[];
  others: Attention[];
  overall: Overall;
  note: string | null;
}) {
  if (critical.length === 0 && others.length === 0) {
    const { label, tone } =
      overall === "nominal"
        ? {
            label: "All systems nominal: every reading is current and nothing needs attention.",
            tone: "ok" as const,
          }
        : { label: "Waiting for the first readings.", tone: "neutral" as const };
    return (
      <section className="gm-alerts" aria-label="Alerts">
        <p className="gm-calm" data-tone={tone}>
          <span>
            {label}
            {note && <small>{note}</small>}
          </span>
        </p>
      </section>
    );
  }
  const warnings = others.filter((a) => a.severity === "warning").length;
  const notes = others.length - warnings;
  const rest = [
    warnings > 0 ? plural(warnings, "warning") : null,
    notes > 0 ? plural(notes, "note") : null,
  ].filter(Boolean);
  return (
    <section className="gm-alerts" aria-label="Alerts">
      {critical.length > 0 && (
        <ul className="gm-critical">
          {critical.map((a) => (
            <Finding key={a.id} item={a} full />
          ))}
        </ul>
      )}
      {rest.length > 0 && (
        <p className="gm-more" data-tone={warnings > 0 ? "warn" : "info"}>
          <span>
            {critical.length > 0 ? "Also " : ""}
            {rest.join(" and ")}.{" "}
            <a href={`#${ATTENTION_ID}`}>
              {others.length === 1 ? "See it" : "See them"} under Attention.
            </a>
          </span>
        </p>
      )}
    </section>
  );
}

export default function GodmodeConsole({
  snapshot,
  now,
  actions,
  localTools,
}: {
  snapshot: ConsoleSnapshot;
  now: number;
  actions?: ReactNode;
  /** Owner-controlled local tools; this console itself performs no requests. */
  localTools?: ReactNode;
}) {
  const overallState = deriveOverall(snapshot, now);
  const overall = OVERALL[overallState];
  const attention = deriveAttention(snapshot, now);
  const critical = attention.filter((a) => a.severity === "critical");
  const others = attention.filter((a) => a.severity !== "critical");
  const federationNote =
    snapshot.federation.state === "missing" && snapshot.federation.kind === "absent"
      ? "Federation is not in this build, so it was not checked."
      : null;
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

      <Alerts critical={critical} others={others} overall={overallState} note={federationNote} />

      <section className="gm-panel gm-hero" aria-label="Node health">
        <UptimeFigure {...props} />
        <Heartbeat pulses={snapshot.pulses} />
      </section>

      {others.length > 0 && (
        <Panel title="Attention" wide id={ATTENTION_ID}>
          <ul className="gm-list gm-findings">
            {others.map((a) => (
              <Finding key={a.id} item={a} full={false} />
            ))}
          </ul>
          {federationNote && <p className="gm-note">{federationNote}</p>}
        </Panel>
      )}

      <Panel title="From record to public evidence" wide>
        <p className="gm-note">
          Four separate stages. Each one is checked on its own: a signed checkpoint is not a
          timestamp, and a timestamp receipt is not an archive accepting the entry.
        </p>
        <ol className="gm-stages">
          {deriveStages(snapshot).map((stage, i) => (
            <li key={stage.title} data-tone={stage.tone}>
              <h3>
                <span className="gm-step" aria-hidden="true">
                  {i + 1}
                </span>
                {stage.title}
              </h3>
              <p className="gm-meaning">{stage.meaning}</p>
              <span className="ods-pill" data-tone={stage.tone}>
                {stage.label}
              </span>
              <p>{stage.note}</p>
            </li>
          ))}
        </ol>
      </Panel>

      {localTools}
      <ShardsPanel {...props} />
      <TimestampsPanel {...props} />
      <KeysPanel {...props} />
      <StoragePanel {...props} />
      <FederationPanel {...props} />
      <AccessPanel {...props} />
    </div>
  );
}
