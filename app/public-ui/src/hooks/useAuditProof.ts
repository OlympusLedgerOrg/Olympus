/**
 * useAuditProof — existence-evidence audit hook.
 *
 * Accepts two kinds of dropped JSON:
 *
 *   1. **Path evidence** (ADR-0045 step 4) — the existence witness
 *      `GET /monitor/proof/{contentHash}` serves, as `DOWNLOAD_PATH_EVIDENCE`
 *      on ProofResultPanel saves it. Verified entirely in this browser by
 *      `verifyRecordExistence`: the depth-20 Poseidon path is folded and the
 *      Baby Jubjub snapshot signature checked under an in-window
 *      `checkpoint_authority` anchor. No Groth16 proof and no server verdict.
 *   2. **Legacy Groth16 bundle** (`document_existence`) — produced by the
 *      retired `zk_bundle` route. Its proof math is still checked via
 *      `POST /zk/verify` until that identifier is retired too.
 *
 * A `non_existence` bundle is rejected as an unknown circuit: ADR-0045 removed
 * that circuit, and the server answers it `410 Gone`.
 *
 * Redaction is no longer a Groth16 circuit (ADR-0030 V3 is signed-Merkle); the
 * Redaction tab verifies V3 bundles in-app via `verifyRedactionBundleV3`.
 *
 * A Groth16 bundle is parsed into `{circuit, proofJson, publicSignals}` and
 * submitted to POST /zk/verify via `verifyZkProof`; a witness is recognised by
 * its `pathElementsHex` field and never reaches /zk/verify.
 */
import { useCallback, useRef, useState } from "react";
import {
  verifyAnchoredExistence,
  verifyRecordExistence,
  verifyZkProof,
  type AnchoredVerifyResult,
  type MonitorProofResponse,
  type RecordExistenceResult,
  type ZkCircuit,
  type ZkVerifyResponse,
} from "../lib/api";
import { getStoredApiKey } from "../lib/storage";

export type AuditStage = "idle" | "ready" | "verifying" | "done" | "error";

interface ParsedBundle {
  circuit: ZkCircuit;
  proofJson: string;
  publicSignals: string[];
  /** Anchoring metadata, present in bundles the retired `zk_bundle` route produced.
   *  When set on a `document_existence` bundle, the audit auto-runs the
   *  trust-anchored verify path that binds the proof's public signals to a
   *  server-side signed snapshot. */
  contentHash?: string;
  snapshotRoot?: string;
  snapshotIndex?: number;
  snapshotSize?: number;
}

const KNOWN_CIRCUITS: readonly ZkCircuit[] = ["document_existence"] as const;

function isCircuit(s: unknown): s is ZkCircuit {
  return typeof s === "string" && (KNOWN_CIRCUITS as readonly string[]).includes(s);
}

/// Parse a dropped JSON bundle into the canonical {circuit, proofJson,
/// publicSignals} triple.  Accepts both snake_case (server output) and
/// camelCase (snarkjs-style) keys.  `proof` may be either a string or an
/// object — the verify endpoint wants a JSON string, so objects are
/// re-serialised here.
function parseBundle(raw: unknown): ParsedBundle {
  if (!raw || typeof raw !== "object") {
    throw new Error("Bundle must be a JSON object.");
  }
  const obj = raw as Record<string, unknown>;

  const circuitRaw = obj.circuit ?? obj.circuit_type ?? obj.circuitName;
  if (!isCircuit(circuitRaw)) {
    throw new Error(
      `Bundle is missing a 'circuit' field, or names an unknown circuit. ` +
        `Expected one of: ${KNOWN_CIRCUITS.join(", ")}.`,
    );
  }

  const proofRaw = obj.proof_json ?? obj.proofJson ?? obj.proof;
  if (proofRaw === undefined || proofRaw === null) {
    throw new Error("Bundle is missing a 'proof_json' / 'proof' field.");
  }
  const proofJson = typeof proofRaw === "string" ? proofRaw : JSON.stringify(proofRaw);

  const signalsRaw = obj.public_signals ?? obj.publicSignals;
  if (!Array.isArray(signalsRaw)) {
    throw new Error("Bundle is missing a 'public_signals' array.");
  }
  const publicSignals = signalsRaw.map((s, i) => {
    if (typeof s === "string") return s;
    if (typeof s === "number" || typeof s === "bigint") return String(s);
    throw new Error(`public_signals[${i}] must be a string or number.`);
  });

  // Optional anchoring metadata. Accept snake_case (downloaded bundles) and
  // camelCase (raw server responses). None of these are required — their
  // absence just means anchored verify can't run.
  const asStr = (v: unknown): string | undefined =>
    typeof v === "string" && v.trim() ? v : undefined;
  const asNum = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
  const contentHash = asStr(obj.content_hash) ?? asStr(obj.contentHash);
  const snapshotRoot = asStr(obj.snapshot_root) ?? asStr(obj.snapshotRoot);
  const snapshotIndex = asNum(obj.snapshot_index) ?? asNum(obj.snapshotIndex);
  const snapshotSize = asNum(obj.snapshot_size) ?? asNum(obj.snapshotSize);

  return {
    circuit: circuitRaw,
    proofJson,
    publicSignals,
    contentHash,
    snapshotRoot,
    snapshotIndex,
    snapshotSize,
  };
}

/// Whether a dropped JSON object is path evidence rather than a Groth16 bundle.
/// `pathElementsHex` is the witness's distinguishing field: no Groth16 bundle
/// shape carries it.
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

type Loaded =
  { kind: "groth16"; bundle: ParsedBundle } | { kind: "witness"; witness: MonitorProofResponse };

function parseAny(raw: unknown): Loaded {
  return isWitnessShape(raw)
    ? { kind: "witness", witness: parseWitness(raw) }
    : { kind: "groth16", bundle: parseBundle(raw) };
}

/// The state fields a freshly loaded input sets.
function loadedFields(loaded: Loaded): Pick<AuditProofState, "parsed" | "witness"> {
  return loaded.kind === "witness"
    ? { parsed: null, witness: loaded.witness }
    : { parsed: loaded.bundle, witness: null };
}

export interface AuditProofState {
  stage: AuditStage;
  bundleName: string | null;
  /** The loaded Groth16 bundle. Mutually exclusive with `witness`. */
  parsed: ParsedBundle | null;
  /** The loaded path evidence. Mutually exclusive with `parsed`. */
  witness: MonitorProofResponse | null;
  result: ZkVerifyResponse | null;
  /** Anchored-verify outcome, populated only for `document_existence`
   *  bundles carrying a `content_hash`. `null` otherwise. The `valid` field
   *  here is the strict overall verdict — proof math AND signal binding AND
   *  trusted-issuer snapshot must all pass. */
  anchor: AnchoredVerifyResult | null;
  /** Offline path-verification outcome, populated only for path evidence. */
  existence: RecordExistenceResult | null;
  error: string | null;
}

const INITIAL: AuditProofState = {
  stage: "idle",
  bundleName: null,
  parsed: null,
  witness: null,
  result: null,
  anchor: null,
  existence: null,
  error: null,
};

export function useAuditProof() {
  const [state, setState] = useState<AuditProofState>(INITIAL);
  // `audit()` is invoked from a button click; the parsed bundle lives in
  // state for rendering, but we mirror it in a ref so the callback can read
  // the latest value without depending on a stale closure.
  const parsedRef = useRef<Loaded | null>(null);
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
      const loaded = parseAny(JSON.parse(text));
      parsedRef.current = loaded;
      setState({
        ...INITIAL,
        stage: "ready",
        bundleName: file.name,
        ...loadedFields(loaded),
      });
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
      const loaded = parseAny(JSON.parse(text));
      parsedRef.current = loaded;
      setState((prev) => ({
        ...INITIAL,
        stage: "ready",
        bundleName: prev.bundleName,
        ...loadedFields(loaded),
      }));
    } catch (e) {
      // A rejected paste replaces the previous bundle: drop its parse and any
      // verdict, or the tab keeps showing that verdict under the new error and
      // `audit()` can still run the discarded bundle.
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
    const loaded = parsedRef.current;
    if (!loaded) return;
    const generation = ++generationRef.current;
    setState((prev) => ({
      ...prev,
      stage: "verifying",
      error: null,
      result: null,
      anchor: null,
      existence: null,
    }));
    if (loaded.kind === "witness") {
      // Path evidence: everything is recomputed here. No /zk/verify call and
      // no server verdict — `serverReportsValid` is never consulted.
      try {
        const existence = await verifyRecordExistence(loaded.witness);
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
      return;
    }
    const parsed = loaded.bundle;
    try {
      const apiKey = getStoredApiKey() || undefined;
      const result = await verifyZkProof(parsed, apiKey);

      // Auto-run anchored verify for document_existence when the bundle
      // carries a content_hash. Bundles the retired zk_bundle route issued always
      // include it; older hand-rolled or partial bundles won't, and the UI
      // will surface that as "anchor: unchecked".
      let anchor: AnchoredVerifyResult | null = null;
      if (result.valid && parsed.circuit === "document_existence" && parsed.contentHash) {
        try {
          anchor = await verifyAnchoredExistence(
            {
              circuit: parsed.circuit,
              proofJson: parsed.proofJson,
              publicSignals: parsed.publicSignals,
              contentHash: parsed.contentHash,
              snapshotRoot: parsed.snapshotRoot,
              snapshotIndex: parsed.snapshotIndex,
              snapshotSize: parsed.snapshotSize,
            },
            apiKey,
          );
        } catch (e) {
          // Anchored-verify failure is surfaced as part of the result
          // panel, not as a hard error — the proof math result is still
          // meaningful on its own.
          anchor = {
            valid: false,
            proofMathValid: result.valid,
            signalsBindToSnapshot: false,
            pathVerifiedOffline: false,
            // The anchor fetch is part of what failed, so nothing was
            // verified under any key — claiming a self-reported anchor here
            // would overstate what happened.
            anchorWasSelfReported: false,
            reason: null,
            detail: `anchored verify failed: ${e instanceof Error ? e.message : String(e)}`,
          };
        }
      }

      if (generation !== generationRef.current) return;
      setState((prev) => ({ ...prev, stage: "done", result, anchor }));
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
