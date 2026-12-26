// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY } from "../../lib/api";
import type { ConsoleSnapshot } from "../../lib/nodeConsole";
import GodmodeConsole from "./GodmodeConsole";
import { deriveFlow, deriveProgress, deriveStages, deriveSummary } from "./evidence";
import { buildScenario } from "./fixtures";
import { age, bytes, duration, elapsed, millis, shortHash } from "./format";
import { axisTicks, probeStats } from "./probes";

const NOW = Date.UTC(2026, 11, 19, 20, 0, 0);
const base = buildScenario("healthy", NOW);

function show(over: Partial<ConsoleSnapshot>) {
  return render(
    <MemoryRouter>
      <GodmodeConsole snapshot={{ ...base, ...over }} now={NOW} />
    </MemoryRouter>,
  );
}
const region = (name: string) => within(screen.getByRole("region", { name }));
const timestamp = (over: Partial<ConsoleSnapshot>) => deriveStages({ ...base, ...over })[2].label;

describe("GodmodeConsole", () => {
  it("offers no control that could change the node", () => {
    const { container } = show({});
    expect(screen.queryAllByRole("button")).toHaveLength(0);
    expect(container.querySelectorAll("form, input, select, textarea")).toHaveLength(0);
  });

  it("shows no totals before the first readings arrive", () => {
    const loading = { state: "loading" } as const;
    show({ pulses: [], smt: loading, shards: loading, checkpoints: {}, anchors: loading });
    expect(screen.getByRole("status")).toHaveTextContent("Status unknown");
    expect(region("Node health").getByText("Unknown")).toBeInTheDocument();
    expect(region("State tree").getByText("Reading…")).toBeInTheDocument();
    expect(region("Alerts").getByText("Waiting for the first readings.")).toBeInTheDocument();
    expect(region("Alerts").queryByText(/nominal/)).not.toBeInTheDocument();
  });

  it("explains a refused session instead of showing empty panels", () => {
    const refused = {
      state: "missing",
      kind: "forbidden",
      status: 403,
      reason: "HTTP 403: x",
    } as const;
    show({ smt: refused, accounts: refused });
    expect(region("Access").getByText(/needs an admin account/)).toBeInTheDocument();
    expect(region("Alerts").getByText(/not an admin session/)).toBeInTheDocument();
  });

  it("names a missing checkpoint key", () => {
    show({
      authorities: { state: "missing", kind: "failed", status: 503, reason: "HTTP 503: none" },
    });
    expect(region("Signing keys").getByText("Not loaded")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Critical");
  });

  it("tells a stale trust list from a missing checkpoint key", () => {
    const stale = {
      state: "missing",
      kind: "failed",
      status: 503,
      reason: "HTTP 503: This node's trust list is stale or grants no checkpoint key",
      code: TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
    } as const;
    show({ authorities: stale });
    expect(region("Signing keys").getByText("Trust list stale")).toBeInTheDocument();
    expect(region("Signing keys").queryByText("Not loaded")).not.toBeInTheDocument();
    expect(screen.getByText(/Checkpoint trust list is stale/)).toBeInTheDocument();
    expect(screen.queryByText(/^No checkpoint key/)).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Critical");
  });

  it("never shows old keys once the trust list stops granting them", () => {
    const { authorities } = base;
    if (authorities.state !== "ready") throw new Error("fixture");
    show({
      authorities: {
        state: "stale",
        data: authorities.data,
        at: NOW - 60_000,
        reason: "HTTP 503: stale",
        code: TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY,
      },
    });
    expect(region("Signing keys").getByText("Trust list stale")).toBeInTheDocument();
    expect(region("Signing keys").queryByText("Pinned")).not.toBeInTheDocument();
  });

  it("labels a trust-list key as authorized by the trust list, with no pin warning", () => {
    show({
      authorities: {
        state: "ready",
        at: NOW,
        data: {
          suite: "slh-dsa-sha2-256s",
          windowBounds: "inclusive",
          selfReported: true,
          entries: [
            {
              keyIdHex: "ab".repeat(32),
              publicKeyHex: "cd".repeat(64),
              source: "trust_list",
              validFrom: 100,
              validUntil: 199,
            },
          ],
        },
      },
    });
    expect(region("Signing keys").getByText("Trust list")).toBeInTheDocument();
    expect(region("Signing keys").queryByText("Not pinned")).not.toBeInTheDocument();
    expect(screen.queryByText("Checkpoint key is not pinned")).not.toBeInTheDocument();
  });

  it("says when a shard was not read", () => {
    show({ checkpoints: { files: base.checkpoints.files } });
    expect(region("Shards").getAllByText(/^Not read\./)).toHaveLength(1);
  });

  it("marks a missing checkpoint as last known once its reading is old", () => {
    const old = { state: "stale", data: null, at: NOW - 1, reason: "x" } as const;
    show({ checkpoints: { ...base.checkpoints, files: old } });
    expect(region("Shards").getByText("No signed checkpoint when last read")).toBeInTheDocument();
    expect(region("Shards").queryByText("No signed checkpoint yet")).not.toBeInTheDocument();
  });

  it("says federation was not checked when the build lacks it", () => {
    const absent = { state: "missing", kind: "absent", status: 501, reason: "x" } as const;
    show({ federation: absent, peers: absent });
    expect(region("Alerts").getByText(/so it was not checked/)).toBeInTheDocument();
  });

  it("shows one calm line, not an empty card, when nothing needs attention", () => {
    show({});
    expect(region("Alerts").getByText(/^All systems nominal/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Attention" })).not.toBeInTheDocument();
  });

  it("makes the only finding the banner, with no action it cannot perform", () => {
    show(buildScenario("slow", NOW));
    const alerts = region("Alerts");
    expect(alerts.getByText("3 Bitcoin timestamps pending for over a day")).toBeInTheDocument();
    expect(alerts.getByText(/so it was not checked/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Attention" })).not.toBeInTheDocument();
    // The preview page passes no control, so the banner must not offer one.
    expect(alerts.queryByRole("link")).not.toBeInTheDocument();
    expect(alerts.queryByRole("button")).not.toBeInTheDocument();
  });

  it("puts a finding's control with that finding, wherever it is shown", () => {
    const controls = { "ots-slow": <button type="button">check</button> };
    const page = (s: ConsoleSnapshot) => (
      <MemoryRouter>
        <GodmodeConsole snapshot={s} now={NOW} controls={controls} />
      </MemoryRouter>
    );
    const { rerender } = render(page(buildScenario("slow", NOW)));
    expect(region("Alerts").getByRole("button", { name: "check" })).toBeInTheDocument();
    // With a critical finding on top, the slow timestamp moves to the list.
    rerender(page(buildScenario("attention", NOW)));
    expect(region("Alerts").queryByRole("button")).not.toBeInTheDocument();
    expect(region("Attention").getByRole("button", { name: "check" })).toBeInTheDocument();
    rerender(page(base));
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("lists the findings the banner does not show, once each", () => {
    const { container } = show({
      ...buildScenario("slow", NOW),
      redaction: { state: "ready", at: NOW, data: { slhDsa: null } },
    });
    expect(region("Alerts").getByText("No redaction key")).toBeInTheDocument();
    const link = region("Alerts").getByRole("link", { name: "1 more finding under Attention" });
    expect(container.querySelector(link.getAttribute("href") ?? "")).not.toBeNull();
    expect(region("Attention").getAllByRole("listitem")).toHaveLength(1);
    expect(region("Attention").queryByText("No redaction key")).not.toBeInTheDocument();
  });

  it("shows a node's only shard as a card", () => {
    show(buildScenario("slow", NOW));
    expect(region("Shard").getByText("files")).toBeInTheDocument();
    expect(region("Shard").getByText("Signed 2 d ago")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Shards" })).not.toBeInTheDocument();
  });

  it("measures the longest Bitcoin wait against the 24 h warning", () => {
    show(buildScenario("slow", NOW));
    expect(
      region("Timestamps").getByText("1 d 04 h, 4 h 00 min past the 24 h mark"),
    ).toBeInTheDocument();
    expect(region("Timestamps").getByText("1 checkpoint · 4 services")).toBeInTheDocument();
  });

  it("marks the headline figures as old when the state tree reading is", () => {
    const data = "data" in base.smt ? base.smt.data : null;
    if (!data) throw new Error("fixture");
    show({ smt: { state: "stale", data, at: NOW - 240_000, reason: "x" } });
    const notes = region("Node health").getAllByText("Last read 4 min ago");
    expect(notes).toHaveLength(2);
    for (const note of notes) expect(note.closest("[data-old]")).not.toBeNull();
  });

  it("drops the colour of a shard row whose checkpoint reading is old", () => {
    const { files } = base.checkpoints;
    const old = "data" in files ? files.data : null;
    show({
      checkpoints: {
        ...base.checkpoints,
        files: { state: "stale", data: old, at: 1, reason: "x" },
      },
    });
    const row = region("Shards").getByRole("row", { name: /^files/ });
    expect(row).toHaveAttribute("data-old");
    expect(region("Shards").getByRole("row", { name: /^county-records/ })).not.toHaveAttribute(
      "data-old",
    );
  });

  it("describes a hovered probe, then returns to the summary", () => {
    const { container } = show({});
    const slot = container.querySelectorAll(".gm-slot[data-status]")[0];
    expect(screen.getByText(/90 of 90 probes healthy/)).toBeInTheDocument();
    fireEvent.pointerEnter(slot);
    expect(screen.getByText("answered in 3 ms", { selector: "strong" })).toBeInTheDocument();
    fireEvent.pointerLeave(screen.getByRole("img", { name: /Heartbeat/ }));
    expect(screen.getByText(/90 of 90 probes healthy/)).toBeInTheDocument();
  });
});

describe("evidence stages", () => {
  it("keeps commit, checkpoint, timestamp and archive as four named stages", () => {
    expect(deriveStages(base).map((s) => s.title)).toEqual([
      "Committed",
      "Signed checkpoint",
      "Externally timestamped",
      "Public archive",
    ]);
    show({});
    const stages = within(
      screen.getByRole("region", { name: "From record to public evidence" }),
    ).getAllByRole("listitem");
    expect(stages.map((li) => li.querySelector("h3")?.textContent)).toEqual([
      "1Committed",
      "2Signed checkpoint",
      "3Externally timestamped",
      "4Public archive",
    ]);
  });

  it("never marks a stage healthy from an unread or old reading", () => {
    const old = <T,>(feed: { state: string; data?: T }) =>
      ({ state: "stale", data: (feed as { data: T }).data, at: 1, reason: "x" }) as const;
    const stale = deriveStages({
      ...base,
      smt: old(base.smt),
      anchors: old(base.anchors),
      shards: old(base.shards),
    });
    for (const stage of stale.slice(0, 3)) expect(stage.tone, stage.title).not.toBe("ok");
    expect(stale[3].tone).toBe("neutral");
  });
});

describe("status sentence", () => {
  const slow = buildScenario("slow", NOW);
  const say = (s: ConsoleSnapshot) => {
    const { ledger, bitcoin } = deriveSummary(s);
    return [ledger, bitcoin].filter(Boolean).join(" ");
  };

  it("says a pending Bitcoin timestamp is pending, though another receipt is stored", () => {
    show(slow);
    expect(
      screen.getByText(/^Your record is committed and signed\./, { selector: "p" }),
    ).toHaveTextContent("Bitcoin timestamp still pending.");
  });

  it("claims less about signing across several shards", () => {
    expect(say(base)).toBe(
      "Your 1,284 records are committed, with no signing backlog seen. Bitcoin timestamp verified.",
    );
  });

  it("does not say signed while records wait, and says nothing of Bitcoin then", () => {
    expect(say(buildScenario("pending", NOW))).toBe(
      "Your 3 records are committed. About 3 are not signed yet.",
    );
  });

  it("says a reading is missing instead of guessing", () => {
    expect(say(buildScenario("offline", NOW))).toBe("The ledger has no current reading.");
    expect(say({ ...slow, checkpoints: {} })).toContain("every record is unknown");
    const failed = { state: "missing", kind: "failed", status: 500, reason: "x" } as const;
    expect(say({ ...slow, anchors: failed })).toContain("Timestamp status unknown.");
  });

  it("does not credit Bitcoin with another service's receipt", () => {
    const rows = "data" in slow.anchors ? slow.anchors.data : [];
    const only = (kind: string) =>
      ({ state: "ready", at: NOW, data: rows.filter((r) => r.anchor_kind === kind) }) as const;
    expect(say({ ...slow, anchors: only("rfc3161") })).toContain("none is from Bitcoin");
    expect(say({ ...slow, anchors: only("nothing") })).toContain("No timestamp receipt found.");
  });
});

describe("RFC 3161 receipt status", () => {
  const rows = "data" in base.anchors ? base.anchors.data : [];
  const ready = (data: typeof rows) => ({ state: "ready", at: NOW, data }) as const;

  it.each([
    ["upgraded", "The Bitcoin proof names a block this node has not checked."],
    ["verified", "Bitcoin timestamp verified."],
  ])("keeps RFC 3161 visible with %s Bitcoin evidence", (phase, expected) => {
    const singleShard = buildScenario("slow", NOW);
    const own = "data" in singleShard.anchors ? singleShard.anchors.data : [];
    const receipts = own.map((r) =>
      r.anchor_kind === "ots"
        ? { ...r, metadata: { phase }, verified_at: phase === "verified" ? r.submitted_at : null }
        : r,
    );
    const withBitcoin = { ...singleShard, anchors: ready(receipts) };
    expect(deriveSummary(withBitcoin).bitcoin).toBe(expected);
    expect(deriveSummary(withBitcoin).rfc3161).toContain("RFC 3161: receipt stored.");
    expect(deriveStages(withBitcoin)[2].note).toContain("RFC 3161: receipt stored.");
    show(withBitcoin);
    expect(
      screen.getByText(/^Your record is committed and signed\./, { selector: "p" }),
    ).toHaveTextContent("RFC 3161: receipt stored.");
  });

  it("reports an absent RFC 3161 receipt without changing the Bitcoin status", () => {
    const s = { ...base, anchors: ready(rows.filter((r) => r.anchor_kind !== "rfc3161")) };
    expect(deriveSummary(s).bitcoin).toBe("Bitcoin timestamp verified.");
    expect(deriveSummary(s).rfc3161).toContain("RFC 3161: no receipt found");
    expect(deriveStages(s)[2].note).toContain("RFC 3161: no receipt found");
  });

  it("does not count a historical or unrelated receipt towards every current shard", () => {
    expect(deriveSummary(base).rfc3161).toContain(
      "receipts stored for 1 of 2 signed checkpoint tips",
    );
    const rfc = rows.find((r) => r.anchor_kind === "rfc3161")!;
    const withBoth = {
      ...base,
      anchors: ready([...rows, { ...rfc, checkpoint_id: "sample-county-records" }]),
    };
    expect(deriveSummary(withBoth).rfc3161).toContain(
      "receipts stored for 2 of 2 signed checkpoint tips",
    );
    const historical = {
      ...base,
      anchors: ready(
        rows.map((r) => (r.anchor_kind === "rfc3161" ? { ...r, checkpoint_id: "older" } : r)),
      ),
    };
    expect(deriveSummary(historical).rfc3161).toContain("no receipt found");
  });

  it("does not infer current RFC 3161 status from stale or unavailable readings", () => {
    const stale = {
      ...base,
      anchors: { state: "stale", data: rows, at: NOW, reason: "x" } as const,
    };
    expect(deriveSummary(stale).rfc3161).toBe("RFC 3161: status unknown.");
    expect(deriveStages(stale)[2].note).toContain("RFC 3161: status unknown.");
    expect(deriveStages({ ...base, checkpoints: {} })[2].note).toContain(
      "RFC 3161: status unknown.",
    );
  });

  it("does not turn an RFC 3161 receipt into a verified Bitcoin timestamp", () => {
    const single = buildScenario("slow", NOW);
    const own = "data" in single.anchors ? single.anchors.data : [];
    const s = {
      ...single,
      anchors: ready(
        own
          .filter((r) => r.anchor_kind === "rfc3161")
          .map((r) => ({
            ...r,
            verified_at: r.submitted_at,
          })),
      ),
    };
    expect(deriveSummary(s).rfc3161).toContain("RFC 3161: receipt stored.");
    expect(deriveSummary(s).bitcoin).toContain("none is from Bitcoin");
    expect(deriveStages(s)[2].label).toBe("Receipt stored");
  });
});

describe("pipeline light", () => {
  const slow = buildScenario("slow", NOW);
  const failed = { state: "missing", kind: "failed", status: 500, reason: "x" } as const;

  it("stalls at the timestamp while Bitcoin is pending, and never lights the archive", () => {
    expect(deriveFlow(slow)).toEqual(["pass", "pass", "stall", undefined]);
    expect(deriveFlow(base)).toEqual(["pass", "pass", "pass", undefined]);
  });

  it("stalls at the checkpoint while records wait for one", () => {
    expect(deriveFlow(buildScenario("pending", NOW))).toEqual([
      "pass",
      "stall",
      undefined,
      undefined,
    ]);
  });

  it("does not show an unread or missing timestamp as pending", () => {
    expect(deriveFlow({ ...slow, anchors: failed })[2]).toBeUndefined();
    expect(deriveFlow({ ...slow, anchors: { state: "ready", at: NOW, data: [] } })[2]).toBe(
      undefined,
    );
    expect(deriveFlow({ ...slow, checkpoints: {} })[1]).toBeUndefined();
    expect(deriveFlow({ ...slow, smt: failed })).toEqual(Array(4).fill(undefined));
  });
});

describe("checkpoint heartbeat", () => {
  const slow = buildScenario("slow", NOW);
  const page = (s: ConsoleSnapshot) => (
    <MemoryRouter>
      <GodmodeConsole snapshot={s} now={NOW} />
    </MemoryRouter>
  );
  const { files } = slow.checkpoints;
  const tip = "data" in files ? files.data : null;

  it("starts again only for a new checkpoint", () => {
    const { container, rerender } = render(page(slow));
    const first = container.querySelector(".gm-beat");
    expect(first).not.toBeNull();
    rerender(page({ ...slow, checkpoints: { files: { state: "ready", at: NOW, data: tip } } }));
    expect(container.querySelector(".gm-beat")).toBe(first);
    const next = tip && { ...tip, checkpointId: "sample-next" };
    rerender(page({ ...slow, checkpoints: { files: { state: "ready", at: NOW, data: next } } }));
    expect(container.querySelector(".gm-beat")).not.toBe(first);
  });

  it("does not beat when nothing is signed", () => {
    const { container } = render(page(buildScenario("pending", NOW)));
    expect(container.querySelector(".gm-beat")).toBeNull();
  });
});

describe("stage progress", () => {
  const line = (over: Partial<ConsoleSnapshot>, i: number) =>
    deriveProgress({ ...base, ...over }, NOW)[i];

  it("reports measured figures and never an archive time", () => {
    const slow = deriveProgress(buildScenario("slow", NOW), NOW);
    expect(slow.map((p) => p.value)).toEqual(["1", "2 d ago", "1 d 04 h", "—"]);
    expect(slow.map((p) => p.tone)).toEqual(["ok", "ok", "warn", "neutral"]);
  });

  it("is unknown, not old, when a reading is not current", () => {
    const failed = { state: "missing", kind: "failed", status: 500, reason: "x" } as const;
    expect(line({ smt: failed }, 0).value).toBe("Unknown");
    expect(line({ checkpoints: {} }, 1).value).toBe("Unknown");
    expect(line({ anchors: failed }, 2).value).toBe("Unknown");
  });
});

describe("probe statistics", () => {
  const probe = (latencyMs: number | null) => ({
    ...base.pulses[0],
    latencyMs,
    status: latencyMs === null ? ("down" as const) : ("up" as const),
  });

  it("counts missed probes as unhealthy but gives them no response time", () => {
    const times = Array.from({ length: 20 }, (_, i) => probe(i + 1));
    expect(probeStats([...times, probe(null)])).toEqual({
      healthy: 20,
      times: { median: 11, p95: 19, slowest: 20 },
    });
    expect(probeStats([probe(null)])).toEqual({ healthy: 0, times: null });
  });

  it("scales the axis to a round number at or above the slowest probe", () => {
    expect(axisTicks(0)).toEqual([0, 5, 10, 15, 20]);
    expect(axisTicks(41)).toEqual([0, 20, 40, 60, 80]);
    expect(axisTicks(90_000).at(-1)).toBeGreaterThanOrEqual(90_000);
  });
});

describe("timestamp stage", () => {
  it("is only as strong as the weakest shard", () => {
    expect(timestamp({})).toBe("Verified in Bitcoin");
    const rows = "data" in base.anchors ? base.anchors.data : [];
    const without = (shard: string) =>
      ({
        state: "ready",
        at: NOW,
        data: rows.filter((r) => r.checkpoint_id !== `sample-${shard}`),
      }) as const;
    expect(timestamp({ anchors: without("files") })).toBe("No receipt found");
    const pending = rows.map((r) => ({ ...r, verified_at: null, metadata: { phase: "pending" } }));
    expect(timestamp({ anchors: { state: "ready", at: NOW, data: pending } })).toBe(
      "Receipt stored",
    );
  });

  it("claims nothing while any shard's checkpoint is unread", () => {
    const { files } = base.checkpoints;
    expect(timestamp({ checkpoints: { files } })).toBe("Unknown now");
    expect(timestamp({ checkpoints: {} })).toBe("Unknown now");
  });

  it("is unknown, not missing, when receipts were not read", () => {
    const failed = { state: "missing", kind: "failed", status: 500, reason: "x" } as const;
    expect(timestamp({ anchors: failed })).toBe("Unknown now");
  });
});

describe("format", () => {
  it("formats durations, ages, sizes and hashes", () => {
    expect(duration(59)).toBe("00:00:59");
    expect(duration(12 * 86_400 + 16_267)).toBe("12d 04:31:07");
    expect(age(NOW - 59_000, NOW)).toBe("just now");
    expect(age(NOW - 90 * 60_000, NOW)).toBe("1 h ago");
    expect(age(NOW - 3 * 86_400_000, NOW)).toBe("3 d ago");
    expect(elapsed(30_000)).toBe("under 1 min");
    expect(elapsed(59 * 60_000)).toBe("59 min");
    expect(elapsed(4 * 3_600_000)).toBe("4 h 00 min");
    expect(elapsed(28 * 3_600_000)).toBe("1 d 04 h");
    expect(bytes(512)).toBe("512 B");
    expect(bytes(23_300_000)).toBe("22.2 MB");
    expect(millis(0.4)).toBe("under 1 ms");
    expect(shortHash("abcdef")).toBe("abcdef");
    expect(shortHash("0123456789abcdef0123")).toBe("01234567…ef0123");
  });
});
