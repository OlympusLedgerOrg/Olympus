import { describe, expect, it } from "vitest";
import { hashVerificationToVerdict, proofVerificationToVerdict } from "./verdictHelpers";
import type { HashVerificationResponse, ProofVerificationResponse } from "./types";

const baseHash: HashVerificationResponse = {
  content_hash: "ch",
  proof_id: "pid",
  record_id: "rid",
  shard_id: "7",
  record_type: "file",
  ledger_entry_hash: "leh",
  timestamp: "2026-05-28T00:00:00Z",
  issuer: "Olympus",
  snapshot_root: "sr",
  snapshot_index: 4,
  snapshot_size: 5,
  evidence: "/ingest/records/hash/ch/inclusion",
  is_redacted: false,
};

describe("hashVerificationToVerdict", () => {
  it("never claims a verdict from the receipt alone", () => {
    // Nothing in a receipt is signed: the server's proof status decides.
    expect(hashVerificationToVerdict(baseHash).verdict).toBe("pending");
  });

  it("shows the ingest-time snapshot root and position", () => {
    const r = hashVerificationToVerdict(baseHash);
    expect(r.details.find((d) => d.key === "Snapshot Root at Ingest")?.value).toBe("sr");
    expect(r.details.find((d) => d.key === "Snapshot Position")?.value).toBe("4 of 5");
  });

  it("omits the snapshot rows for a Poseidon-era receipt", () => {
    const r = hashVerificationToVerdict({
      ...baseHash,
      snapshot_root: null,
      snapshot_index: null,
      snapshot_size: null,
    });
    expect(r.details.find((d) => d.key === "Snapshot Root at Ingest")).toBeUndefined();
    expect(r.details.find((d) => d.key === "Snapshot Position")).toBeUndefined();
  });

  it("shows no Poseidon or Merkle rows", () => {
    const keys = hashVerificationToVerdict(baseHash).details.map((d) => d.key);
    expect(keys.filter((k) => /poseidon|merkle/i.test(k))).toEqual([]);
  });

  it("formats the timestamp as a locale string", () => {
    const r = hashVerificationToVerdict(baseHash);
    const ts = r.details.find((d) => d.key === "Committed")?.value;
    expect(ts).not.toBe(baseHash.timestamp);
    expect(typeof ts).toBe("string");
  });
});

describe("proofVerificationToVerdict", () => {
  const make = (
    status: ProofVerificationResponse["status"],
    extra: Partial<ProofVerificationResponse> = {},
  ): ProofVerificationResponse => ({
    content_hash: "ch",
    status,
    detail: "info",
    known_to_server: true,
    snapshot_root: null,
    snapshot_index: null,
    snapshot_size: null,
    ...extra,
  });

  it("status=verified → verified verdict + ok snapshot status", () => {
    const r = proofVerificationToVerdict(make("verified"));
    expect(r.verdict).toBe("verified");
    expect(r.details.find((d) => d.key === "Snapshot Status")?.status).toBe("ok");
  });

  it("status=invalid → failed verdict + err snapshot status", () => {
    const r = proofVerificationToVerdict(make("invalid"));
    expect(r.verdict).toBe("failed");
    expect(r.details.find((d) => d.key === "Snapshot Status")?.status).toBe("err");
  });

  it("status=pending → pending verdict, distinct from unknown (not a rejection)", () => {
    const r = proofVerificationToVerdict(make("pending"));
    expect(r.verdict).toBe("pending");
    expect(r.details.find((d) => d.key === "Snapshot Status")?.status).toBe("warn");
  });

  it("shows the configured attempt cadence without promising publication", () => {
    const r = proofVerificationToVerdict(make("pending", { checkpoint_interval_secs: 300 }));
    expect(r.details.find((d) => d.key === "Checkpoint Cadence")?.value).toBe(
      "next attempt within ~5 min; publication can take longer",
    );
    expect(
      proofVerificationToVerdict(make("pending")).details.find(
        (d) => d.key === "Checkpoint Cadence",
      ),
    ).toBeUndefined();
  });

  it("pending with checkpointing disabled is loud, not a cadence promise", () => {
    const r = proofVerificationToVerdict(
      make("pending", {
        checkpoint_interval_secs: 300,
        checkpoint_production_enabled: false,
        checkpoint_disabled_reason: "checkpoint production is disabled: no key provisioned",
      }),
    );
    expect(r.details.find((d) => d.key === "Checkpoint Production")).toMatchObject({
      status: "err",
      value: expect.stringContaining("disabled"),
    });
    expect(r.details.find((d) => d.key === "Checkpoint Cadence")).toBeUndefined();
  });

  it("status=unknown → unknown verdict + err snapshot status", () => {
    const r = proofVerificationToVerdict(make("unknown"));
    expect(r.verdict).toBe("unknown");
    expect(r.details.find((d) => d.key === "Snapshot Status")?.status).toBe("err");
  });

  it("appends Snapshot Root when present", () => {
    const r = proofVerificationToVerdict(make("verified", { snapshot_root: "sr" }));
    expect(r.details.find((d) => d.key === "Snapshot Root")?.value).toBe("sr");
  });

  it("known_to_server=false maps to warn status on 'Known to Server' row", () => {
    const r = proofVerificationToVerdict(make("unknown", { known_to_server: false }));
    expect(r.details.find((d) => d.key === "Known to Server")?.status).toBe("warn");
  });
});
