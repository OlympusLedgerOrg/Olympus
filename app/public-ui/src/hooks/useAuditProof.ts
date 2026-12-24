/**
 * useAuditProof — existence-evidence audit hook.
 *
 * Accepts **path evidence**: the existence witness
 * `GET /monitor/proof/{contentHash}` serves, as `DOWNLOAD_PATH_EVIDENCE` on
 * ProofResultPanel saves it. Verified entirely in this browser by
 * `verifyRecordExistence`: the leaf is recomputed from the content hash, the
 * 32-level BLAKE3 path is folded to the checkpoint's signed root, and the
 * checkpoint's SLH-DSA signature is checked under a trusted key (ADR-0048
 * step 4). No Groth16 proof and no server verdict.
 *
 * A legacy Groth16 bundle (anything carrying a `circuit` field, such as the
 * retired `zk_bundle` route's `document_existence` output) is refused with a
 * pointer to the path evidence for the same record: ADR-0045 retired every
 * Groth16 identifier, and `/zk/verify` answers them `410 Gone`.
 *
 * Redaction is no longer a Groth16 circuit (ADR-0048 V5 is signed-Merkle); the
 * Redaction tab verifies V4 and V5 bundles in-app via `verifyRedactionBundle`.
 */
import { useCallback, useRef, useState } from "react";
import {
  verifyRecordExistence,
  type MonitorProofResponse,
  type RecordExistenceResult,
} from "../lib/api";

export type AuditStage = "idle" | "ready" | "verifying" | "done" | "error";

/// The error for a dropped Groth16 bundle. Names the record when the bundle
/// carries its content hash, so the auditor can fetch that record's path.
function retiredBundleError(obj: Record<string, unknown>): Error {
  const hash = [obj.content_hash, obj.contentHash].find(
    (v): v is string => typeof v === "string" && v.trim() !== "",
  );
  const where = hash
    ? ` Download the path evidence for record ${hash} (GET /monitor/proof/${hash}) and audit that.`
    : " Download the record's path evidence from the Verify tab and audit that.";
  return new Error(
    `Groth16 proof bundles are retired (ADR-0045): the server no longer verifies them.${where}`,
  );
}

/// Whether a dropped JSON object is format-3 path evidence. `recordSiblings`
/// plus a `checkpoint` object is its distinguishing shape.
function isWitnessShape(raw: unknown): boolean {
  return (
    !!raw &&
    typeof raw === "object" &&
    "recordSiblings" in raw &&
    typeof (raw as Record<string, unknown>).checkpoint === "object"
  );
}

/// Parse path evidence into a `MonitorProofResponse`, checking only the field
/// *types*. Field *values* (hex form, path length, index bits) are left to
/// `verifyRecordExistence`, which reports them with a typed reason instead of
/// a parse error.
function parseWitness(raw: unknown): MonitorProofResponse {
  const obj = raw as Record<string, unknown>;
  const strIn = (o: Record<string, unknown>, k: string, where: string): string => {
    const v = o[k];
    if (typeof v !== "string" || !v.trim()) {
      throw new Error(`Path evidence is missing a '${where}${k}' string.`);
    }
    return v;
  };
  const str = (k: string) => strIn(obj, k, "");
  const siblings = obj.recordSiblings;
  if (!Array.isArray(siblings) || !siblings.every((e) => typeof e === "string")) {
    throw new Error("Path evidence 'recordSiblings' must be an array of strings.");
  }
  const bits = obj.recordBits;
  if (!Array.isArray(bits) || !bits.every((i) => typeof i === "number")) {
    throw new Error("Path evidence 'recordBits' must be an array of numbers.");
  }
  const cp = obj.checkpoint as Record<string, unknown>;
  const c = (k: string) => strIn(cp, k, "checkpoint.");
  return {
    contentHash: str("contentHash"),
    proofId: typeof obj.proofId === "string" ? obj.proofId : "",
    shardId: str("shardId"),
    originalRoot: str("originalRoot"),
    recordLeaf: str("recordLeaf"),
    recordIndex: str("recordIndex"),
    recordSiblings: siblings as string[],
    recordBits: bits as number[],
    checkpoint: {
      checkpointId: typeof cp.checkpointId === "string" ? cp.checkpointId : "",
      formatVersion: c("formatVersion"),
      shardId: c("shardId"),
      snapshotRoot: c("snapshotRoot"),
      size: c("size"),
      signedAtUnix: c("signedAtUnix"),
      priorRoot: c("priorRoot"),
      blake3SmtRoot: c("blake3SmtRoot"),
      pqSuite: c("pqSuite"),
      keyIdHex: c("keyIdHex"),
      signatureHex: c("signatureHex"),
    },
    // Carried for display only; `verifyRecordExistence` never consults it.
    serverReportsValid: obj.serverReportsValid === true,
  };
}

/// Parse dropped JSON into path evidence, refusing a Groth16 bundle and
/// Poseidon-era evidence by name.
function parseEvidence(raw: unknown): MonitorProofResponse {
  if (!raw || typeof raw !== "object") {
    throw new Error("Evidence must be a JSON object.");
  }
  if (isWitnessShape(raw)) return parseWitness(raw);
  const obj = raw as Record<string, unknown>;
  if ("circuit" in obj || "circuit_type" in obj || "circuitName" in obj) {
    throw retiredBundleError(obj);
  }
  if ("pathElementsHex" in obj) {
    throw new Error(
      "This is Poseidon-era path evidence, which predates the BLAKE3 snapshot tree " +
        "(ADR-0048) and can no longer be verified. Download the record's evidence again.",
    );
  }
  if (Array.isArray(obj.segments)) {
    throw new Error("This is a redaction bundle. Check it with its PDF under Audit a redaction.");
  }
  throw new Error("Not path evidence: the JSON has no 'recordSiblings' array and 'checkpoint'.");
}

export interface AuditProofState {
  stage: AuditStage;
  bundleName: string | null;
  /** The loaded path evidence. */
  witness: MonitorProofResponse | null;
  /** Offline path-verification outcome. */
  existence: RecordExistenceResult | null;
  error: string | null;
}

const INITIAL: AuditProofState = {
  stage: "idle",
  bundleName: null,
  witness: null,
  existence: null,
  error: null,
};

export function useAuditProof() {
  const [state, setState] = useState<AuditProofState>(INITIAL);
  const [checkpointPin, setCheckpointPin] = useState("");
  const pinRef = useRef({ value: "" });
  // `audit()` is invoked from a button click; the parsed evidence lives in
  // state for rendering, but we mirror it in a ref so the callback can read
  // the latest value without depending on a stale closure.
  const parsedRef = useRef<MonitorProofResponse | null>(null);
  // Bumped whenever the bundle changes or an audit starts. Async work
  // (reading a dropped file, an audit round-trip) captures it and drops its
  // result if it moved: the bundle field stays editable while verifying, so
  // a late response would otherwise overwrite whatever replaced it.
  const generationRef = useRef(0);

  const onCheckpointPinChange = useCallback((value: string) => {
    if (value === pinRef.current.value) return;
    // A change invalidates audits, not an in-flight file read. Object identity
    // also rejects obsolete results if the user changes the pin and back.
    pinRef.current = { value };
    setCheckpointPin(value);
    if (parsedRef.current) {
      setState((prev) => ({ ...prev, stage: "ready", error: null, existence: null }));
    }
  }, []);

  const reset = useCallback(() => {
    generationRef.current += 1;
    parsedRef.current = null;
    pinRef.current = { value: "" };
    setCheckpointPin("");
    setState(INITIAL);
  }, []);

  const onBundleFile = useCallback(async (file: File) => {
    const generation = ++generationRef.current;
    parsedRef.current = null;
    setState({ ...INITIAL, bundleName: file.name });
    try {
      const text = await file.text();
      if (generation !== generationRef.current) return;
      const witness = parseEvidence(JSON.parse(text));
      parsedRef.current = witness;
      setState({ ...INITIAL, stage: "ready", bundleName: file.name, witness });
    } catch (e) {
      if (generation !== generationRef.current) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  const onBundleText = useCallback((text: string) => {
    generationRef.current += 1;
    if (!text.trim()) {
      parsedRef.current = null;
      setState(INITIAL);
      return;
    }
    try {
      const witness = parseEvidence(JSON.parse(text));
      parsedRef.current = witness;
      setState((prev) => ({ ...INITIAL, stage: "ready", bundleName: prev.bundleName, witness }));
    } catch (e) {
      // A rejected paste replaces the previous evidence: drop its parse and
      // any verdict, or the tab keeps showing that verdict under the new error
      // and `audit()` can still run the discarded evidence.
      parsedRef.current = null;
      setState((prev) => ({
        ...INITIAL,
        bundleName: prev.bundleName,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  const audit = useCallback(async () => {
    const witness = parsedRef.current;
    if (!witness) return;
    const generation = ++generationRef.current;
    const pin = pinRef.current;
    const publicKeyHex = pin.value === "" ? undefined : pin.value.trim();
    if (publicKeyHex !== undefined && !/^[0-9a-f]{128}$/i.test(publicKeyHex)) {
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: "Enter a 128-character hexadecimal checkpoint public key, or clear the field.",
        existence: null,
      }));
      return;
    }
    setState((prev) => ({ ...prev, stage: "verifying", error: null, existence: null }));
    // Everything is recomputed here. No server verdict: `serverReportsValid`
    // is never consulted.
    try {
      const existence = await verifyRecordExistence(witness, { publicKeyHex });
      if (generation !== generationRef.current || pin !== pinRef.current) return;
      setState((prev) => ({ ...prev, stage: "done", existence }));
    } catch (e) {
      if (generation !== generationRef.current || pin !== pinRef.current) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  return {
    ...state,
    checkpointPin,
    onCheckpointPinChange,
    onBundleFile,
    onBundleText,
    audit,
    reset,
  };
}
