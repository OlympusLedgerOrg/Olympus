import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { getPublicStats, type PublicStatsResponse } from "../lib/api";
import { playGlitchSound } from "../lib/audio";
import type { Tab, VerdictState } from "../lib/types";
import { useHashVerification } from "../hooks/useHashVerification";
import { useProofVerification } from "../hooks/useProofVerification";
import { useFileCommit } from "../hooks/useFileCommit";
import { useWasmStatus } from "../hooks/useWasmStatus";
import { useAuditProof } from "../hooks/useAuditProof";
import { useEmbeddedRedaction } from "../hooks/useEmbeddedRedaction";
import { useRedactionAudit } from "../hooks/useRedactionAudit";
import { useRedactionCreate } from "../hooks/useRedactionCreate";
import { useSkin } from "../skins/SkinContext";
import CommandDeck from "../components/CommandDeck";
import CommitPrompt from "../components/CommitPrompt";
import ProofCard from "../components/ProofCard";
import EmbeddedRedactionPanel from "../components/EmbeddedRedactionPanel";
import ProofResultPanel from "../components/ProofResultPanel";
import RecentVerifications from "../components/RecentVerifications";
import StatCards from "../components/StatCards";
import HashTab from "../tabs/HashTab";
import AuditProofTab from "../tabs/AuditProofTab";
import RedactionTab from "../tabs/RedactionTab";
import RedactTab from "../tabs/RedactTab";
import "../styles/home.css";

const FALLBACK_STATS: PublicStatsResponse = {
  nodes: 0,
  shards: 0,
  proofs: 0,
  sbts_issued: 0,
  uptime: "0s",
  uptime_seconds: 0,
};

const WORKSPACE: Record<Tab, string> = {
  hash: "Verify a file or hash",
  audit: "Audit path evidence",
  redaction: "Audit a redaction",
  redact: "Create a redaction",
};

export default function HomePage() {
  const workspaceRef = useRef<HTMLElement>(null);
  const [activeTab, setActiveTab] = useState<Tab>("hash");
  const [verdictResult, setVerdictResult] = useState<VerdictState | null>(null);
  const { skin } = useSkin();

  const statsQuery = useQuery({
    queryKey: ["public-stats"],
    queryFn: getPublicStats,
    staleTime: 15_000,
    refetchInterval: 30_000,
    gcTime: 0,
    placeholderData: FALLBACK_STATS,
    retry: false, // don't spam retries while server is starting
    throwOnError: false, // never let a stats fetch crash the page
  });
  const stats = statsQuery.data ?? FALLBACK_STATS;

  const location = useLocation();
  const hashHook = useHashVerification(setVerdictResult);
  const setHashInput = hashHook.setHashInput;
  useEffect(() => {
    const state = location.state as { contentHash?: unknown } | null;
    const fromState = typeof state?.contentHash === "string" ? state.contentHash : "";
    const fromHash = location.hash.replace(/^#/, "");
    const candidate = fromState || fromHash;
    if (/^[0-9a-fA-F]{64}$/.test(candidate)) {
      setHashInput(candidate.toLowerCase());
    }
  }, [location.hash, location.state, setHashInput]);
  const proofHook = useProofVerification(setVerdictResult);
  const fileHook = useFileCommit(setVerdictResult, hashHook.submitHash);
  const auditHook = useAuditProof();
  const redactionHook = useRedactionAudit();
  const redactCreateHook = useRedactionCreate();
  const { wasmError } = useWasmStatus();
  const embeddedResult = useEmbeddedRedaction(fileHook.droppedFile);
  // It answers for the dropped file, not for a hash typed afterwards.
  const embedded = activeTab === "hash" && verdictResult?.source !== "hash" ? embeddedResult : null;

  const switchTab = (id: Tab) => {
    setActiveTab(id);
    setVerdictResult(null);
    hashHook.setHashError(null);
    proofHook.setProofError(null);
    fileHook.resetCommit();
    auditHook.reset();
    redactionHook.reset();
    redactCreateHook.reset();
    playGlitchSound("blip");
  };

  // A redacted copy never matches by hash. Carry the dropped file over to the
  // check that can pass it, so only the bundle is left to add.
  const auditDroppedFile = (file: File) => {
    switchTab("redaction");
    void redactionHook.onFile(file);
  };

  const clearWorkspace = () => {
    setVerdictResult(null);
    hashHook.reset();
    proofHook.reset();
    fileHook.reset();
    auditHook.reset();
    redactionHook.reset();
    redactCreateHook.reset();
  };

  const isPending = hashHook.hashMutation.isPending || proofHook.proofMutation.isPending;
  const operationLabel = isPending ? "VERIFYING" : verdictResult ? "ANSWERED" : "IDLE";
  const statCards = [
    { label: "NODES", value: stats.nodes ?? stats.copies ?? 0 },
    { label: "PROOFS", value: stats.proofs },
    { label: "SHARDS", value: stats.shards },
    { label: "SBTS", value: stats.sbts_issued },
  ];

  return (
    <div className="home">
      <div className="console-hero">
        <div>
          <h1 className="home-title" data-glow={skin.effects?.showGlow || undefined}>
            Drop a file. <span>Prove it existed. Prove it was not changed.</span>
          </h1>
          <p className="home-lede">
            Olympus hashes your file on this device and checks the hash against the signed,
            append-only ledger. No upload is needed to verify.
          </p>
        </div>
        <div className="status-stack">
          <span className="ods-pill" data-tone={statsQuery.isError ? "err" : "ok"}>
            API_{statsQuery.isError ? "OFFLINE" : "LIVE"}
          </span>
          <span className="ods-pill" data-tone={isPending ? "warn" : "neutral"}>
            {operationLabel}
          </span>
        </div>
      </div>

      <StatCards cards={statCards} onRefetch={() => void statsQuery.refetch()} />

      <div className="verify-grid">
        <div style={{ minWidth: 0 }}>
          <section
            ref={workspaceRef}
            className="ods-panel workspace"
            aria-label={WORKSPACE[activeTab]}
          >
            {activeTab === "hash" && (
              <HashTab
                hashInput={hashHook.hashInput}
                setHashInput={(v) => {
                  hashHook.setHashInput(v);
                  hashHook.setHashError(null);
                }}
                hashError={hashHook.hashError}
                hashStatus={hashHook.hashStatus}
                isPending={isPending}
                onSubmit={hashHook.submitHash}
                onPaste={hashHook.pasteHash}
                onClear={() => {
                  hashHook.reset();
                  fileHook.reset();
                  setVerdictResult(null);
                }}
                apiKey={hashHook.apiKey}
                setApiKey={hashHook.setApiKey}
                wasmError={wasmError}
                onFile={fileHook.onFile}
                onFileHash={fileHook.onHash}
                onFileProgress={fileHook.onProgress}
                fileProgress={fileHook.fileProgress}
              />
            )}
            {activeTab === "audit" && (
              <AuditProofTab
                stage={auditHook.stage}
                bundleName={auditHook.bundleName}
                witness={auditHook.witness}
                existence={auditHook.existence}
                error={auditHook.error}
                checkpointPin={auditHook.checkpointPin}
                onCheckpointPinChange={auditHook.onCheckpointPinChange}
                onBundleFile={auditHook.onBundleFile}
                onBundleText={auditHook.onBundleText}
                onAudit={() => void auditHook.audit()}
                onReset={auditHook.reset}
              />
            )}
            {activeTab === "redaction" && (
              <RedactionTab
                stage={redactionHook.stage}
                fileName={redactionHook.fileName}
                fileHash={redactionHook.fileHash}
                fileProgress={redactionHook.fileProgress}
                bundleName={redactionHook.bundleName}
                parsed={redactionHook.parsed}
                issuerPubkeyHex={redactionHook.issuerPubkeyHex}
                issuerKeyAutofilled={redactionHook.issuerKeyAutofilled}
                verified={redactionHook.verified}
                verifyReason={redactionHook.verifyReason}
                error={redactionHook.error}
                onFile={redactionHook.onFile}
                onBundleFile={redactionHook.onBundleFile}
                onIssuerPubkey={redactionHook.setIssuerPubkey}
                onAudit={() => void redactionHook.audit()}
                onReset={redactionHook.reset}
              />
            )}
            {activeTab === "redact" && <RedactTab hook={redactCreateHook} />}
          </section>

          {embedded && <EmbeddedRedactionPanel result={embedded} />}
          {verdictResult && !(embedded && verdictResult.verdict === "unknown") ? (
            <div>
              <ProofResultPanel verdict={verdictResult} />
              <ProofCard
                key={verdictResult.displayHash}
                verdict={verdictResult}
                fileName={
                  verdictResult.source === "file" ? (fileHook.droppedFile?.name ?? null) : null
                }
              />
              {verdictResult.verdict === "unknown" &&
                verdictResult.source === "file" &&
                fileHook.droppedFile && (
                  <button
                    type="button"
                    className="ods-btn"
                    style={{ marginTop: "0.75rem" }}
                    onClick={() => {
                      if (fileHook.droppedFile) auditDroppedFile(fileHook.droppedFile);
                    }}
                  >
                    CHECK_AS_REDACTED_COPY
                  </button>
                )}
              {verdictResult.verdict === "unknown" &&
                fileHook.droppedFile &&
                fileHook.commitStage !== "done" && (
                  <CommitPrompt
                    file={fileHook.droppedFile}
                    apiKey={fileHook.apiKey}
                    setApiKey={fileHook.setApiKey}
                    commitStage={fileHook.commitStage}
                    commitError={fileHook.commitError}
                    onCommit={fileHook.commitFile}
                    onReset={fileHook.resetCommit}
                    originalHash={fileHook.originalHash}
                    setOriginalHash={fileHook.setOriginalHash}
                  />
                )}
            </div>
          ) : null}

          <CommandDeck
            activeTab={activeTab}
            onSelect={(id) => {
              switchTab(id);
              // The cards sit below the workspace they change.
              workspaceRef.current?.scrollIntoView?.({ block: "nearest" });
            }}
          />
        </div>

        <aside className="console-side">
          <RecentVerifications
            onSelect={(entry) => {
              switchTab("hash");
              hashHook.setHashInput(entry.hash);
              hashHook.submitHash(entry.hash);
            }}
          />

          <div className="side-panel">
            {/* /commit is deliberately not a top-bar tab, but it must be
                reachable by clicking: it is the only surface with
                shard/record/granularity controls (QA7 found it orphaned). */}
            <Link to="/commit" className="ods-btn side-action">
              COMMIT_A_FILE
            </Link>
            <button type="button" className="ods-btn-ghost side-action" onClick={clearWorkspace}>
              RESET_CONSOLE
            </button>
          </div>
        </aside>
      </div>
    </div>
  );
}
