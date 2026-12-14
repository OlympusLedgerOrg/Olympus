/**
 * useAuditProof — existence-evidence audit hook.
 *
 * Accepts **path evidence** (ADR-0045 step 4): the existence witness
 * `GET /monitor/proof/{contentHash}` serves, as `DOWNLOAD_PATH_EVIDENCE` on
 * ProofResultPanel saves it. Verified entirely in this browser by
 * `verifyRecordExistence`: the depth-20 Poseidon path is folded and the Baby
 * Jubjub snapshot signature checked under an in-window `checkpoint_authority`
 * anchor. No Groth16 proof and no server verdict.
 *
 * A legacy Groth16 bundle (anything carrying a `circuit` field, such as the
 * retired `zk_bundle` route's `document_existence` output) is refused with a
 * pointer to the path evidence for the same record: ADR-0045 retired every
 * Groth16 identifier, and `/zk/verify` answers them `410 Gone`.
 *
 * Redaction is no longer a Groth16 circuit (ADR-0030 V3 is signed-Merkle); the
 * Redaction tab verifies V3 and V4 bundles in-app via `verifyRedactionBundle`.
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

/// Whether a dropped JSON object is path evidence. `pathElementsHex` is the
/// witness's distinguishing field: no Groth16 bundle shape carries it.
function isWitnessShape(raw: unknown): boolean {
  return !!raw && typeof raw === "object" && "pathElementsHex" in raw;
}

/// Parse path evidence into a `MonitorProofResponse`, checking only the field
/// *types* `verifyRecordExistence` needs. Field *values* (hex form, path
/// length, index bits) are left to `verifySnapshot`, which reports them with a
/// typed reason instead of a parse error.
function parseWitness(raw: unknown): MonitorProofResponse {
  const obj = raw as Record<string, unknown>;
  const str = (k: string): string => {
    const v = obj[k];
    if (typeof v !== "string" || !v.trim()) {
      throw new Error(`Path evidence is missing a '${k}' string.`);
    }
    return v;
  };
  const int = (k: string): number => {
    const v = obj[k];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
      throw new Error(`Path evidence '${k}' must be a non-negative integer.`);
    }
    return v;
  };
  const elements = obj.pathElementsHex;
  if (!Array.isArray(elements) || !elements.every((e) => typeof e === "string")) {
    throw new Error("Path evidence 'pathElementsHex' must be an array of strings.");
  }
  const indices = obj.pathIndices;
  if (!Array.isArray(indices) || !indices.every((i) => typeof i === "number")) {
    throw new Error("Path evidence 'pathIndices' must be an array of numbers.");
  }
  const signedAt = obj.signedAtUnix;
  if (signedAt !== undefined && signedAt !== null && typeof signedAt !== "number") {
    throw new Error("Path evidence 'signedAtUnix' must be a number or null.");
  }
  return {
    contentHash: str("contentHash"),
    proofId: typeof obj.proofId === "string" ? obj.proofId : "",
    shardId: typeof obj.shardId === "string" ? obj.shardId : "",
    originalRoot: str("originalRoot"),
    snapshotRoot: str("snapshotRoot"),
    snapshotIndex: int("snapshotIndex"),
    snapshotSize: int("snapshotSize"),
    pathElementsHex: elements as string[],
    pathIndices: indices as number[],
    signatureR8x: str("signatureR8x"),
    signatureR8y: str("signatureR8y"),
    signatureS: str("signatureS"),
    signedAtUnix: signedAt ?? null,
    // Carried for display only; `verifyRecordExistence` never consults it.
    serverReportsValid: obj.serverReportsValid === true,
  };
}

/// Parse dropped JSON into path evidence, refusing a Groth16 bundle by name.
function parseEvidence(raw: unknown): MonitorProofResponse {
  if (!raw || typeof raw !== "object") {
    throw new Error("Evidence must be a JSON object.");
  }
  if (isWitnessShape(raw)) return parseWitness(raw);
  const obj = raw as Record<string, unknown>;
  if ("circuit" in obj || "circuit_type" in obj || "circuitName" in obj) {
    throw retiredBundleError(obj);
  }
  throw new Error("Not path evidence: the JSON has no 'pathElementsHex' array.");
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
  // `audit()` is invoked from a button click; the parsed evidence lives in
  // state for rendering, but we mirror it in a ref so the callback can read
  // the latest value without depending on a stale closure.
  const parsedRef = useRef<MonitorProofResponse | null>(null);
  // Bumped whenever the bundle changes or an audit starts. Async work
  // (reading a dropped file, an audit round-trip) captures it and drops its
  // result if it moved: the bundle field stays editable while verifying, so
  // a late response would otherwise overwrite whatever replaced it.
  const generationRef = useRef(0);

  const reset = useCallback(() => {
    generationRef.current += 1;
    parsedRef.current = null;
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
    setState((prev) => ({ ...prev, stage: "verifying", error: null, existence: null }));
    // Everything is recomputed here. No server verdict: `serverReportsValid`
    // is never consulted.
    try {
      const existence = await verifyRecordExistence(witness);
      if (generation !== generationRef.current) return;
      setState((prev) => ({ ...prev, stage: "done", existence }));
    } catch (e) {
      if (generation !== generationRef.current) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  return {
    ...state,
    onBundleFile,
    onBundleText,
    audit,
    reset,
  };
}
