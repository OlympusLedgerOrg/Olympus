import { useCallback, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { verifyProofBundle } from "../lib/api";
import { addRecentVerification } from "../lib/storage";
import type { ProofVerificationRequest, VerdictState } from "../lib/types";
import { proofVerificationToVerdict } from "../lib/verdictHelpers";
import { HASH_RE } from "../lib/constants";

export function useProofVerification(setVerdictResult: (r: VerdictState | null) => void) {
  const [proofInput, setProofInput] = useState("");
  const [proofError, setProofError] = useState<string | null>(null);

  const proofMutation = useMutation({
    mutationFn: verifyProofBundle,
    onSuccess: (data) => {
      const result = proofVerificationToVerdict(data);
      setVerdictResult({ ...result, displayHash: data.content_hash, raw: data });
      addRecentVerification({
        hash: data.content_hash,
        type: "proof",
        verdict: result.verdict,
        timestamp: Date.now(),
      });
    },
    onError: (err) => {
      setProofError(err instanceof Error ? err.message : "Verification failed");
    },
  });

  const submitProof = useCallback(() => {
    setProofError(null);
    setVerdictResult(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(proofInput);
    } catch {
      setProofError("Invalid JSON: paste the record's receipt or evidence");
      return;
    }
    // The server decides from its own rows, so only the content hash (and an
    // optional proof ID to echo) is sent. Accepts a receipt (`content_hash`)
    // or downloaded path evidence (`contentHash`).
    const obj = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
    const hash = obj.content_hash ?? obj.contentHash;
    const proofId = obj.proof_id ?? obj.proofId;
    if (typeof hash !== "string" || !HASH_RE.test(hash.trim().toLowerCase())) {
      setProofError("JSON must include a 64-character hex content_hash");
      return;
    }
    const request: ProofVerificationRequest = { content_hash: hash.trim().toLowerCase() };
    if (typeof proofId === "string") request.proof_id = proofId;
    proofMutation.mutate(request);
  }, [proofInput, proofMutation, setVerdictResult]);

  const reset = useCallback(() => {
    setProofInput("");
    setProofError(null);
  }, []);

  return {
    proofInput,
    setProofInput,
    proofError,
    setProofError,
    proofMutation,
    submitProof,
    reset,
  };
}
