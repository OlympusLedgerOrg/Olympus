// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { AnchorReceipt } from "../../lib/api";
import {
  MAX_SHARDS,
  OTS_SLOW_MS,
  current,
  currentReceipts,
  parseUtc,
  peerFailing,
  receiptStage,
  trustListGrantsNoKey,
  type ConsoleSnapshot,
} from "../../lib/nodeConsole";
import { RECEIPT_LABEL, bestReceipt, oldestPending, strongest, type Tone } from "./evidence";
import { receiptProvenanceLabel } from "./providerProvenance";
import { age, bytes, count, elapsed, hostOf, plural, shortHash } from "./format";
import { Facts, Panel, Reading } from "./Panel";

interface Props {
  snapshot: ConsoleSnapshot;
  now: number;
}

/** Checkpoints drawn in full; every receipt read is listed under "View details". */
const RECENT_CHECKPOINTS = 2;
const KIND: Record<string, string> = {
  ots: "OpenTimestamps",
  rfc3161: "RFC 3161",
  rekor: "Sigstore Rekor",
};

const Pill = ({ tone, children }: { tone: Tone; children: string }) => (
  <span className="ods-pill" data-tone={tone}>
    {children}
  </span>
);

const Hash = ({ hex }: { hex: string }) => <code title={hex}>{shortHash(hex)}</code>;

/** The only shard, as a card beside the evidence path. Also stands in before the list is read. */
export function ShardPanel({ snapshot, now }: Props) {
  const feed = snapshot.shards;
  const only = "data" in feed ? feed.data.at(0) : undefined;
  const checkpoint = only && snapshot.checkpoints[only.shard_id];
  const tip = checkpoint && "data" in checkpoint ? checkpoint.data : null;
  return (
    <Panel
      title="Shard"
      size="side"
      action={
        only && (
          <span className="gm-status" data-old={feed.state === "stale" || undefined}>
            {/* Keyed by checkpoint, so the rings run again only for a new one. */}
            {tip && <span key={tip.checkpointId} className="gm-beat" aria-hidden="true" />}
            <Pill tone={only.active ? "ok" : "neutral"}>{only.active ? "Open" : "Closed"}</Pill>
          </span>
        )
      }
    >
      <Reading feed={feed} now={now}>
        {() =>
          only ? (
            <>
              <p className="gm-shard">{only.shard_id}</p>
              {only.label && <p className="gm-note">{only.label}</p>}
            </>
          ) : (
            <p className="gm-note">No shard is registered.</p>
          )
        }
      </Reading>
      {only && <ShardCheckpoint snapshot={snapshot} now={now} shardId={only.shard_id} />}
    </Panel>
  );
}

function ShardCheckpoint({ snapshot, now, shardId }: Props & { shardId: string }) {
  const receipts = current(snapshot.anchors);
  return (
    <Reading feed={snapshot.checkpoints[shardId] ?? { state: "loading" }} now={now}>
      {(tip) => {
        if (!tip) return <p className="gm-note">No signed checkpoint yet</p>;
        const stage = receipts && bestReceipt(tip, currentReceipts(receipts));
        return (
          <Facts
            rows={[
              ["Records signed", count(Number(tip.size))],
              ["Newest checkpoint", `Signed ${age(Number(tip.signedAtUnix) * 1000, now)}`],
              ["Snapshot root", <Hash hex={tip.snapshotRoot} />],
              [
                "Timestamp",
                stage === undefined ? (
                  "Unknown"
                ) : stage === null ? (
                  "No receipt found"
                ) : (
                  <Pill tone={RECEIPT_LABEL[stage].tone}>{RECEIPT_LABEL[stage].label}</Pill>
                ),
              ],
            ]}
          />
        );
      }}
    </Reading>
  );
}

/** Every shard as a table row, for a node with more than one. */
export function ShardsPanel({ snapshot, now }: Props) {
  const receipts = current(snapshot.anchors);
  const newest = receipts && currentReceipts(receipts);
  return (
    <Panel title="Shards" size="full">
      <Reading feed={snapshot.shards} now={now}>
        {(shards) => (
          <div className="gm-scroll" tabIndex={0} role="region" aria-label="Shard table">
            <table>
              <thead>
                <tr>
                  <th scope="col">Shard</th>
                  <th scope="col">Writes</th>
                  <th scope="col" className="gm-num">
                    Records signed
                  </th>
                  <th scope="col">Newest checkpoint</th>
                  <th scope="col">Snapshot root</th>
                  <th scope="col">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {shards.map((shard) => {
                  const feed = snapshot.checkpoints[shard.shard_id];
                  const tip = feed && "data" in feed ? feed.data : undefined;
                  const stage = tip && newest ? bestReceipt(tip, newest) : undefined;
                  return (
                    // A stale reading keeps its words but loses its colour (godmode.css).
                    <tr key={shard.shard_id} data-old={feed?.state === "stale" || undefined}>
                      <th scope="row">
                        {shard.shard_id}
                        {shard.label && <small>{shard.label}</small>}
                      </th>
                      <td>
                        <Pill tone={shard.active ? "ok" : "neutral"}>
                          {shard.active ? "Open" : "Closed"}
                        </Pill>
                      </td>
                      {tip ? (
                        <>
                          <td className="gm-num">{count(Number(tip.size))}</td>
                          <td>
                            Signed {age(Number(tip.signedAtUnix) * 1000, now)}
                            {feed.state === "stale" && <small>Last known</small>}
                          </td>
                          <td>
                            <Hash hex={tip.snapshotRoot} />
                          </td>
                          <td>
                            {stage === undefined ? (
                              "Unknown"
                            ) : stage === null ? (
                              "No receipt found"
                            ) : (
                              <Pill tone={RECEIPT_LABEL[stage].tone}>
                                {RECEIPT_LABEL[stage].label}
                              </Pill>
                            )}
                          </td>
                        </>
                      ) : (
                        <td colSpan={4}>
                          {feed === undefined
                            ? `Not read. Only the first ${MAX_SHARDS.toString()} shards are.`
                            : feed.state === "loading"
                              ? "Reading…"
                              : tip === null
                                ? feed.state === "stale"
                                  ? "No signed checkpoint when last read"
                                  : "No signed checkpoint yet"
                                : "Checkpoint could not be read"}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Reading>
    </Panel>
  );
}

/** Receipts for one checkpoint, strongest claim first in the heading pill. */
function CheckpointReceipts({ snapshot, now, receipts }: Props & { receipts: AnchorReceipt[] }) {
  const id = receipts[0].checkpoint_id;
  // Only a shard's newest checkpoint is read, so an older one has no root to show.
  const tip = Object.values(snapshot.checkpoints)
    .map((feed) => ("data" in feed ? feed.data : null))
    .find((c) => c && c.checkpointId === id);
  // Bitcoin status when a calendar holds a receipt; the other services never reach Bitcoin.
  const calendars = receipts.filter((r) => r.anchor_kind === "ots");
  const { label, tone } = RECEIPT_LABEL[strongest(calendars.length > 0 ? calendars : receipts)];
  return (
    <li>
      <div className="gm-checkpoint">
        <div>
          <strong>{tip ? "Checkpoint" : "Earlier checkpoint"}</strong>
          <small>
            {tip ? (
              <>
                {tip.shardId} · Signed {age(Number(tip.signedAtUnix) * 1000, now)} · Snapshot{" "}
                <Hash hex={tip.snapshotRoot} />
              </>
            ) : (
              <>
                Anchored hash <Hash hex={receipts[0].anchored_hash} />
              </>
            )}
          </small>
        </div>
        <Pill tone={tone}>{label}</Pill>
      </div>
      <ul className="gm-services" aria-label="Timestamp services">
        {receipts.map((r) => (
          <li key={r.id} data-tone={RECEIPT_LABEL[receiptStage(r)].tone}>
            <span>{hostOf(r.target)}</span>
            <small>
              {age(parseUtc(r.submitted_at), now)} ·{" "}
              {receiptProvenanceLabel(r) ?? RECEIPT_LABEL[receiptStage(r)].label}
            </small>
          </li>
        ))}
      </ul>
    </li>
  );
}

/** How long the slowest Bitcoin timestamp has waited, against the point where it is a warning. */
function PendingWait({ since, now }: { since: number; now: number }) {
  const waited = Math.max(0, now - since);
  const over = waited - OTS_SLOW_MS;
  const scale = Math.max(waited, OTS_SLOW_MS);
  const percent = (ms: number) => `${((ms / scale) * 100).toFixed(1)}%`;
  return (
    <div className="gm-wait" data-tone={over > 0 ? "warn" : "ok"}>
      <p>
        <span>{over > 0 ? "Overdue" : "Waiting for Bitcoin"}</span>
        <strong>
          {over > 0
            ? `${elapsed(waited)}, ${elapsed(over)} past the 24 h mark`
            : `${elapsed(waited)} of 24 h`}
        </strong>
      </p>
      <div className="gm-wait-bar" aria-hidden="true">
        <span style={{ width: percent(Math.min(waited, OTS_SLOW_MS)) }} />
        {over > 0 && <span className="gm-wait-over" style={{ width: percent(over) }} />}
      </div>
      <p className="gm-note">Calendars usually confirm within hours.</p>
    </div>
  );
}

export function TimestampsPanel({ snapshot, now }: Props) {
  const feed = snapshot.anchors;
  const receipts = "data" in feed ? currentReceipts(feed.data) : [];
  const byCheckpoint = new Map<string, AnchorReceipt[]>();
  for (const r of receipts) {
    const id = r.checkpoint_id ?? r.anchored_hash;
    byCheckpoint.set(id, [...(byCheckpoint.get(id) ?? []), r]);
  }
  const groups = [...byCheckpoint.values()];
  const services = new Set(receipts.map((r) => r.target)).size;
  const pending = oldestPending(receipts);
  return (
    <Panel title="Timestamps" size="middle">
      <Reading feed={feed} now={now}>
        {() =>
          receipts.length === 0 ? (
            <p className="gm-note">
              No receipts. Set <code>OLYMPUS_ANCHOR_*</code> to submit checkpoints to a timestamp
              service.
            </p>
          ) : (
            <>
              <p className="gm-note">
                {plural(groups.length, "checkpoint")} · {plural(services, "service")}
              </p>
              <ul className="gm-groups">
                {groups.slice(0, RECENT_CHECKPOINTS).map((group) => (
                  <CheckpointReceipts
                    key={group[0].id}
                    snapshot={snapshot}
                    now={now}
                    receipts={group}
                  />
                ))}
              </ul>
              {pending !== null && <PendingWait since={pending} now={now} />}
              <details className="gm-more-details">
                <summary>View details</summary>
                <div
                  className="gm-scroll"
                  tabIndex={0}
                  role="region"
                  aria-label="Timestamp receipts"
                >
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Service</th>
                        <th scope="col">Submitted</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {receipts.map((r) => {
                        const { label, tone } = RECEIPT_LABEL[receiptStage(r)];
                        return (
                          <tr key={r.id}>
                            <th scope="row">
                              {KIND[r.anchor_kind] ?? r.anchor_kind}
                              <small>{hostOf(r.target)}</small>
                            </th>
                            <td>{age(parseUtc(r.submitted_at), now)}</td>
                            <td>
                              <Pill tone={tone}>{receiptProvenanceLabel(r) ?? label}</Pill>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </details>
            </>
          )
        }
      </Reading>
    </Panel>
  );
}

/**
 * How a checkpoint key's source reads. A `trust_list` key is authorized by
 * the Active trust-list snapshot, so no pin is expected; anything
 * unrecognised reads as unpinned.
 */
function keySource(source: string): { label: string; tone: Tone } {
  if (source === "pinned") return { label: "Pinned", tone: "ok" };
  if (source === "trust_list") return { label: "Trust list", tone: "ok" };
  return { label: "Not pinned", tone: "warn" };
}

const KeyRow = ({ name, id, children }: { name: string; id?: string; children: ReactNode }) => (
  <li>
    <div>
      <span>{name}</span>
      {id && (
        <small>
          <Hash hex={id} />
        </small>
      )}
    </div>
    {children}
  </li>
);

export function KeysPanel({ snapshot, now }: Props) {
  return (
    <Panel title="Signing keys">
      {trustListGrantsNoKey(snapshot.authorities) ? (
        <>
          <Facts rows={[["Checkpoint key", <Pill tone="err">Trust list stale</Pill>]]} />
          <p className="gm-note" data-tone="warn">
            The trust list grants no checkpoint key, so no checkpoint verifies. Loading or pinning a
            key does not fix this.
          </p>
        </>
      ) : snapshot.authorities.state === "missing" && snapshot.authorities.status === 503 ? (
        <Facts rows={[["Checkpoint key", <Pill tone="err">Not loaded</Pill>]]} />
      ) : (
        <Reading feed={snapshot.authorities} now={now}>
          {({ entries }) => (
            <ul className="gm-list">
              {entries.map((k) => {
                const { label, tone } = keySource(k.source);
                return (
                  <KeyRow key={k.keyIdHex} name="Checkpoint key" id={k.keyIdHex}>
                    <Pill tone={tone}>{label}</Pill>
                  </KeyRow>
                );
              })}
            </ul>
          )}
        </Reading>
      )}
      <Reading feed={snapshot.redaction} now={now}>
        {({ slhDsa }) => (
          <ul className="gm-list">
            <KeyRow name="Redaction key" id={slhDsa?.keyIdHex}>
              {slhDsa ? <Pill tone="ok">Loaded</Pill> : <Pill tone="warn">Not loaded</Pill>}
            </KeyRow>
          </ul>
        )}
      </Reading>
      <p className="gm-note">
        Only public key IDs are shown. Publish them somewhere other than this node.
      </p>
    </Panel>
  );
}

export function StoragePanel({ snapshot, now }: Props) {
  return (
    <Panel title="State tree">
      <Reading feed={snapshot.smt} now={now}>
        {(smt) => (
          <Facts
            rows={[
              ["Records", count(smt.leaf_count)],
              ["Stored nodes", count(smt.node_count)],
              ["Deep nodes", count(smt.deep_nodes)],
              ["Size on disk", bytes(smt.total_bytes)],
              ["Global root", smt.root_hex ? <Hash hex={smt.root_hex} /> : "Empty tree"],
            ]}
          />
        )}
      </Reading>
    </Panel>
  );
}

export function FederationPanel({ snapshot, now }: Props) {
  return (
    <Panel title="Federation" size="half">
      <Reading feed={snapshot.federation} now={now}>
        {(f) => (
          <Facts
            rows={[
              [
                "Gossip",
                <Pill tone={f.enabled ? "ok" : "neutral"}>{f.enabled ? "On" : "Off"}</Pill>,
              ],
              ["Trusted peers", count(f.trusted_peers)],
              ["Peer checkpoints", count(f.total_checkpoints)],
              ["Waiting for witnesses", count(f.pending_witness_checkpoints)],
              ["Equivocation events", count(f.equivocation_events)],
            ]}
          />
        )}
      </Reading>
      {"data" in snapshot.federation && (
        <Reading feed={snapshot.peers} now={now}>
          {(peers) => (
            <ul className="gm-list">
              {peers.map((p) => (
                <li key={p.id}>
                  <div>
                    <strong>{p.name ?? shortHash(p.onion_address)}</strong>
                    <small>
                      {p.last_seen_at
                        ? `Last synced ${age(parseUtc(p.last_seen_at), now)}`
                        : "Never synced"}
                      {peerFailing(p) && p.last_pull_error_msg && `. ${p.last_pull_error_msg}`}
                    </small>
                  </div>
                  {peerFailing(p) ? (
                    <Pill tone="warn">Failing</Pill>
                  ) : (
                    <Pill tone={p.trust_status === "trusted" ? "ok" : "neutral"}>
                      {p.trust_status}
                    </Pill>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Reading>
      )}
    </Panel>
  );
}

export function AccessPanel({ snapshot, now }: Props) {
  const sbts = snapshot.pulses.at(-1)?.sbtsIssued;
  return (
    <Panel title="Access" size="half">
      <Reading feed={snapshot.accounts} now={now}>
        {({ accounts, admins }) => (
          <Facts
            rows={[
              ["Accounts", count(accounts)],
              ["Admins", count(admins)],
              ["Active credentials", sbts == null ? "Unknown" : count(sbts)],
            ]}
          />
        )}
      </Reading>
      <nav className="gm-links" aria-label="Manage access">
        <Link to="/admin/users">Users</Link>
        <Link to="/keys">Keys</Link>
        <Link to="/credentials">Credentials</Link>
      </nav>
    </Panel>
  );
}
