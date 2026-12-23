// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY } from "../../lib/api";
import type { ConsoleSnapshot } from "../../lib/nodeConsole";
import GodmodeConsole from "./GodmodeConsole";
import { deriveStages } from "./evidence";
import { buildScenario } from "./fixtures";
import { age, bytes, duration, millis, shortHash } from "./format";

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
    expect(region("Attention").getByText(/not an admin session/)).toBeInTheDocument();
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
    expect(bytes(512)).toBe("512 B");
    expect(bytes(23_300_000)).toBe("22.2 MB");
    expect(millis(0.4)).toBe("under 1 ms");
    expect(shortHash("abcdef")).toBe("abcdef");
    expect(shortHash("0123456789abcdef0123")).toBe("01234567…ef0123");
  });
});
