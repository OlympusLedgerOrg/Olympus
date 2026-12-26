// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The operator console. Renders a snapshot; performs no request and no action. */
import type { CSSProperties, ReactNode } from "react";
import {
  PULSE_LIMIT,
  deriveAttention,
  deriveOverall,
  deriveUptime,
  type Attention,
  type ConsoleSnapshot,
  type Overall,
  type Severity,
} from "../../lib/nodeConsole";
import { deriveFlow, deriveProgress, deriveStages, deriveSummary, type Tone } from "./evidence";
import { age, count, dateTime, duration, millis, plural, shortHash } from "./format";
import Heartbeat from "./Heartbeat";
import { Panel } from "./Panel";
import { probeStats } from "./probes";
import {
  AccessPanel,
  FederationPanel,
  KeysPanel,
  ShardPanel,
  ShardsPanel,
  StoragePanel,
  TimestampsPanel,
} from "./panels";
import "./godmode.css";
import "../../styles/motion.css";

/** A read-only control to show with a finding, by the finding's ID. */
export type FindingControls = Partial<Record<string, ReactNode>>;

const OVERALL: Record<Overall, { label: string; tone: Tone }> = {
  nominal: { label: "All systems nominal", tone: "ok" },
  attention: { label: "Needs attention", tone: "warn" },
  critical: { label: "Critical", tone: "err" },
  unknown: { label: "Status unknown", tone: "neutral" },
};
const ATTENTION_ID = "gm-attention";
const SEVERITY: Record<Severity, { label: string; tone: Tone }> = {
  critical: { label: "Critical", tone: "err" },
  warning: { label: "Warning", tone: "warn" },
  info: { label: "Info", tone: "info" },
};

/** One headline figure. A missing or old reading says so in place of the figure's note. */
function Stat({
  title,
  figure,
  note,
  old = false,
  className,
}: {
  title: string;
  figure: ReactNode;
  note?: string;
  old?: boolean;
  className?: string;
}) {
  return (
    <div className={className} data-old={old || undefined}>
      <h2>{title}</h2>
      <p className="gm-figure">{figure}</p>
      {note && <p className="gm-note">{note}</p>}
    </div>
  );
}

function UptimeStat({ snapshot, now }: { snapshot: ConsoleSnapshot; now: number }) {
  const uptime = deriveUptime(snapshot.pulses, now);
  const [figure, note] =
    uptime.state === "live"
      ? [duration(uptime.seconds), `Running since ${dateTime(uptime.startedAt)}`]
      : uptime.state === "lost"
        ? ["No signal", `Uptime was last reported ${age(uptime.lastSeenAt, now)}`]
        : ["Unknown", "The server has not reported its uptime"];
  return (
    <Stat
      title="Node uptime"
      figure={figure}
      note={note}
      old={uptime.state !== "live"}
      className="gm-uptime"
    />
  );
}

function HealthStats({ snapshot, now }: { snapshot: ConsoleSnapshot; now: number }) {
  const { pulses, smt } = snapshot;
  const probes = probeStats(pulses);
  const tree = "data" in smt ? smt.data : null;
  const treeNote = smt.state === "stale" ? `Last read ${age(smt.at, now)}` : null;
  const unread = smt.state === "loading" ? "Reading…" : "Not read";
  return (
    <section className="gm-stats" aria-label="Node health">
      <UptimeStat snapshot={snapshot} now={now} />
      <Stat
        title="Probes"
        figure={
          pulses.length > 0
            ? `${count(probes.healthy)} / ${count(pulses.length)} healthy`
            : "None yet"
        }
        note={
          probes.times
            ? `median ${millis(probes.times.median)} · slowest ${millis(probes.times.slowest)}`
            : undefined
        }
      />
      <Stat
        title="Records"
        figure={tree ? count(tree.leaf_count) : unread}
        note={treeNote ?? (tree ? `Stored nodes ${count(tree.node_count)}` : undefined)}
        old={smt.state === "stale"}
      />
      <Stat
        title="Global root"
        figure={
          tree ? (
            tree.root_hex ? (
              <code title={tree.root_hex}>{shortHash(tree.root_hex)}</code>
            ) : (
              "Empty tree"
            )
          ) : (
            unread
          )
        }
        note={treeNote ?? undefined}
        old={smt.state === "stale"}
      />
    </section>
  );
}

function Finding({ item, full, control }: { item: Attention; full: boolean; control?: ReactNode }) {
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
        {control}
      </div>
    </li>
  );
}

/** The most severe finding when none is critical. */
function Banner({
  item,
  rest,
  note,
  control,
}: {
  item: Attention;
  rest: number;
  note: string | null;
  control?: ReactNode;
}) {
  const { label, tone } = SEVERITY[item.severity];
  return (
    <div className="gm-banner" data-tone={tone}>
      <span className="gm-banner-icon" aria-hidden="true" />
      <div className="gm-banner-text">
        <p className="gm-kicker">
          {label}
          {rest > 0 && (
            <>
              {" · "}
              <a href={`#${ATTENTION_ID}`}>{plural(rest, "more finding")} under Attention</a>
            </>
          )}
        </p>
        <strong>{item.title}</strong>
        <p>{item.detail}</p>
        {item.action && (
          <p className="gm-next">
            <span>Next:</span> {item.action}
          </p>
        )}
      </div>
      {control}
      {note && <p className="gm-banner-note">{note}</p>}
    </div>
  );
}

/**
 * Above the readings: critical findings in full, then one line for the rest.
 * With none critical, the most severe finding is the banner. With nothing to
 * report it is a single line, not an empty card.
 */
function Alerts({
  critical,
  others,
  overall,
  note,
  controls,
}: {
  critical: Attention[];
  others: Attention[];
  overall: Overall;
  note: string | null;
  controls: FindingControls;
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
  if (critical.length === 0) {
    return (
      <section className="gm-alerts" aria-label="Alerts">
        <Banner
          item={others[0]}
          rest={others.length - 1}
          note={note}
          control={controls[others[0].id]}
        />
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
      <ul className="gm-critical">
        {critical.map((a) => (
          <Finding key={a.id} item={a} full control={controls[a.id]} />
        ))}
      </ul>
      {rest.length > 0 && (
        <p className="gm-more" data-tone={warnings > 0 ? "warn" : "info"}>
          <span>
            Also {rest.join(" and ")}.{" "}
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
  controls = {},
}: {
  snapshot: ConsoleSnapshot;
  now: number;
  actions?: ReactNode;
  controls?: FindingControls;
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
  // Without a critical finding the first of the others is the banner, so it is not repeated.
  const listed = critical.length > 0 ? others : others.slice(1);
  const manyShards = "data" in snapshot.shards && snapshot.shards.data.length > 1;
  const progress = deriveProgress(snapshot, now);
  const flow = deriveFlow(snapshot);
  const summary = deriveSummary(snapshot);
  const props = { snapshot, now };
  return (
    <div className="gm">
      <header className="gm-head">
        <div className="gm-title">
          <h1>
            GODMODE <span>{"// OPERATOR"}</span>
          </h1>
          <p>Live view of this node. Read only: nothing here changes the ledger, keys or peers.</p>
          <p className="gm-summary" data-tone={summary.tone}>
            {summary.ledger} {summary.bitcoin && <span>{summary.bitcoin}</span>}{" "}
            {summary.rfc3161 && <span>{summary.rfc3161}</span>}
          </p>
        </div>
        <HealthStats {...props} />
        <div className="gm-actions">
          <p role="status" className="gm-overall" data-tone={overall.tone}>
            {overall.label}
          </p>
          {actions}
        </div>
      </header>

      <Alerts
        critical={critical}
        others={others}
        overall={overallState}
        note={federationNote}
        controls={controls}
      />

      {listed.length > 0 && (
        <Panel title="Attention" size="full" id={ATTENTION_ID}>
          <ul className="gm-list gm-findings">
            {listed.map((a) => (
              <Finding key={a.id} item={a} full={false} control={controls[a.id]} />
            ))}
          </ul>
          {critical.length > 0 && federationNote && <p className="gm-note">{federationNote}</p>}
        </Panel>
      )}

      <Panel title="From record to public evidence" size={manyShards ? "full" : "main"}>
        <p className="gm-note gm-lede">
          Four separate stages. Each one is checked on its own: a signed checkpoint is not a
          timestamp, and a timestamp receipt is not an archive accepting the entry.
        </p>
        <ol className="gm-stages">
          {deriveStages(snapshot).map((stage, i) => (
            <li key={stage.title} data-flow={flow[i]} style={{ "--stage": i } as CSSProperties}>
              <div className="gm-stage" data-tone={stage.tone}>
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
              </div>
              {/* The rail marks the stage's state; its length measures nothing. */}
              <div className="gm-progress" data-tone={progress[i].tone}>
                <span className="gm-rail" aria-hidden="true">
                  <span />
                </span>
                <span>{progress[i].label}</span>
                <strong>{progress[i].value}</strong>
                <span className="gm-progress-status">{progress[i].status}</span>
              </div>
            </li>
          ))}
        </ol>
      </Panel>

      {manyShards ? <ShardsPanel {...props} /> : <ShardPanel {...props} />}
      <Panel title={`Response time, last ${PULSE_LIMIT.toString()} probes`} size="chart">
        <Heartbeat pulses={snapshot.pulses} />
      </Panel>
      <TimestampsPanel {...props} />
      <div className="gm-side">
        <KeysPanel {...props} />
        <StoragePanel {...props} />
      </div>
      <FederationPanel {...props} />
      <AccessPanel {...props} />
    </div>
  );
}
