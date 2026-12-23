// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import {
  MAX_SHARDS,
  current,
  currentReceipts,
  parseUtc,
  peerFailing,
  receiptStage,
  trustListGrantsNoKey,
  type ConsoleSnapshot,
} from "../../lib/nodeConsole";
import { RECEIPT_LABEL, bestReceipt, type Tone } from "./evidence";
import { age, bytes, count, shortHash } from "./format";
import { Facts, Panel, Reading } from "./Panel";

interface Props {
  snapshot: ConsoleSnapshot;
  now: number;
}

const RECENT_RECEIPTS = 6;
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

const host = (target: string) => (URL.canParse(target) ? new URL(target).host : target);

export function ShardsPanel({ snapshot, now }: Props) {
  const receipts = current(snapshot.anchors);
  const newest = receipts && currentReceipts(receipts);
  return (
    <Panel title="Shards" wide>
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

export function TimestampsPanel({ snapshot, now }: Props) {
  return (
    <Panel title="Timestamps">
      <Reading feed={snapshot.anchors} now={now}>
        {(rows) => {
          const receipts = currentReceipts(rows);
          if (receipts.length === 0) {
            return (
              <p className="gm-note">
                No receipts. Set <code>OLYMPUS_ANCHOR_*</code> to submit checkpoints to a timestamp
                service.
              </p>
            );
          }
          return (
            <ul className="gm-list">
              {receipts.slice(0, RECENT_RECEIPTS).map((r) => {
                const { label, tone } = RECEIPT_LABEL[receiptStage(r)];
                return (
                  <li key={r.id}>
                    <div>
                      <strong>{KIND[r.anchor_kind] ?? r.anchor_kind}</strong>
                      <small>
                        {host(r.target)}, {age(parseUtc(r.submitted_at), now)}
                      </small>
                    </div>
                    <Pill tone={tone}>{label}</Pill>
                  </li>
                );
              })}
            </ul>
          );
        }}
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
            <Facts
              rows={entries.map((k) => {
                const { label, tone } = keySource(k.source);
                return [
                  `Checkpoint key ${shortHash(k.keyIdHex)}`,
                  <Pill tone={tone}>{label}</Pill>,
                ];
              })}
            />
          )}
        </Reading>
      )}
      <Reading feed={snapshot.redaction} now={now}>
        {({ slhDsa }) => (
          <Facts
            rows={[
              [
                slhDsa ? `Redaction key ${shortHash(slhDsa.keyIdHex)}` : "Redaction key",
                slhDsa ? <Pill tone="ok">Loaded</Pill> : <Pill tone="warn">Not loaded</Pill>,
              ],
            ]}
          />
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
    <Panel title="Federation">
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
    <Panel title="Access">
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
