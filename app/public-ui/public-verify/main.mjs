// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import bundleVerifier from "../../../verifiers/javascript/verify.js";
import recordVerifier from "../../../verifiers/javascript/verify_record.js";
import snapshotTree from "../../../verifiers/javascript/snapshot_tree.js";
import demo from "./demo.json";

const $ = (id) => document.getElementById(id);
const MAX_BYTES = 2 * 1024 * 1024;
let raw = null;
let demoKind = "";
let generation = 0;
const sampleGenesis = "0:" + bytesToHex(snapshotTree.emptyHashes()[snapshotTree.SNAPSHOT_DEPTH]);

function show(verdict, inclusion, history, details, signer = "", timestamp = "Not established") {
  $("verdict").textContent = verdict;
  $("verdict").dataset.verdict = verdict;
  $("inclusion").textContent = inclusion;
  $("history").textContent = history;
  $("timestamp").textContent = timestamp;
  $("signer").textContent = signer || "Not checked";
  $("details").textContent = details;
}

function verify() {
  if (raw === null) {
    show("NO ARTIFACT", "Not checked", "Not checked", "Choose evidence or try the demo.");
    return;
  }
  let parsed,
    signer,
    history = "Not checked",
    timestamp = "Not established";
  try {
    // Pass the original wire text through the shared strict JSON decoder.
    const artifact = bundleVerifier.parseBundleJson(raw);
    const isBundle =
      artifact !== null && typeof artifact === "object" && Object.hasOwn(artifact, "schema");
    parsed = isBundle
      ? bundleVerifier.parseBundle(artifact)
      : recordVerifier.parseEvidence(artifact);
    if (parsed.superseded) {
      show("UNANCHORED", "Not checked", "Not checked", parsed.superseded.reason);
      return;
    }
    signer = isBundle ? artifact.pq_signature.key_id_hex : artifact.checkpoint.keyIdHex;
    history =
      isBundle && parsed.consistency !== null
        ? "History consistency proof included; not verified against a trusted pin"
        : "No history consistency proof in this export";
    // The exact accepted schemas contain no external timestamp receipt/state.
    timestamp = "None in this export; external timestamp status not established";
    const pinnedText = $("public-key").value.trim();
    const anchorText = $("history-pin").value.trim();
    const anchorPin = anchorText ? recordVerifier.parseCheckpointPin(anchorText) : null;
    if (anchorText && !anchorPin)
      throw new Error("History pin must be size:64 lowercase hex characters.");
    if (!pinnedText) {
      show(
        "UNANCHORED",
        "Signature present, signer not pinned — inclusion not verified",
        history,
        "Supply a separately trusted 64-byte SLH-DSA public key. The artifact’s key ID is only a claim.",
        signer + " (claimed)",
        timestamp,
      );
      return;
    }
    if (!/^[0-9a-f]{128}$/.test(pinnedText))
      throw new Error("Public key must be 128 lowercase hex characters.");
    const key = hexToBytes(pinnedText);
    const result = isBundle
      ? bundleVerifier.verifyBundle(artifact, key, anchorPin)
      : recordVerifier.verifyRecordEvidence(artifact, key);
    const isValid = result.verdict === "VALID" || result.verdict === "VALID_WITNESSED";
    if (isValid)
      history = "History consistency proof included and verified against pin " + anchorText;
    show(
      result.verdict,
      isBundle
        ? "Checkpoint append path and signature verified (not a specific document)"
        : "Included in signed checkpoint",
      history,
      result.lines.join("\n"),
      signer + " (verified against supplied public key)",
      timestamp,
    );
  } catch (error) {
    const invalid =
      error instanceof bundleVerifier.VerificationFailure ||
      error instanceof recordVerifier.RecordInvalid;
    show(
      invalid ? "INVALID" : "MALFORMED",
      "Not established",
      history,
      error instanceof Error ? error.message : "Verification failed.",
      signer ? signer + " (unverified)" : "",
      timestamp,
    );
  }
}

function sample(kind, tamper = false) {
  generation++;
  demoKind = kind;
  const copy = structuredClone(demo[kind]);
  if (tamper) {
    const cp = kind === "bundle" ? copy.pq_signature : copy.checkpoint;
    const field = kind === "bundle" ? "signature_hex" : "signatureHex";
    const signature = cp[field];
    // One ASCII hexadecimal byte changes in a newly generated sample copy.
    cp[field] = (signature[0] === "0" ? "1" : "0") + signature.slice(1);
  }
  raw = JSON.stringify(copy);
  $("name").textContent =
    "Dec 25 disposable development demo (" + kind + ")" + (tamper ? " — tampered copy" : "");
  $("public-key").value = demo.publicKeyHex;
  $("history-pin").value = kind === "bundle" ? sampleGenesis : "";
  $("tamper").disabled = false;
  verify();
}

async function loadFile(files) {
  const current = ++generation;
  if (demoKind) {
    $("public-key").value = "";
    $("history-pin").value = "";
  }
  demoKind = "";
  raw = null;
  $("tamper").disabled = true;
  $("name").textContent = files.length === 1 ? files[0].name : "Choose one artifact";
  show("NO ARTIFACT", "Not checked", "Not checked", "");
  if (files.length !== 1 || files[0].size > MAX_BYTES) {
    show("MALFORMED", "Not checked", "Not checked", "Choose one JSON artifact, at most 2 MiB.");
    return;
  }
  try {
    const bytes = new Uint8Array(await files[0].arrayBuffer());
    if (current !== generation) return;
    if (bytes.length > MAX_BYTES) throw new Error("Artifact exceeds the size limit.");
    // Fatal UTF-8 decoding avoids silently changing malformed input bytes.
    raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    verify();
  } catch (error) {
    if (current === generation) show("MALFORMED", "Not checked", "Not checked", String(error));
  }
}

$("artifact").addEventListener("change", (e) => {
  void loadFile(e.target.files);
  e.target.value = "";
});
$("drop").addEventListener("dragover", (e) => e.preventDefault());
$("drop").addEventListener("drop", (e) => {
  e.preventDefault();
  void loadFile(e.dataTransfer.files);
});
$("sample-bundle").addEventListener("click", () => sample("bundle"));
$("sample-path").addEventListener("click", () => sample("path"));
$("tamper").addEventListener("click", () => {
  if (demoKind) sample(demoKind, true);
});
$("check").addEventListener("click", verify);
for (const field of ["public-key", "history-pin"]) {
  $(field).addEventListener("input", () =>
    show("NOT CHECKED", "Not checked", "Not checked", "Pins changed. Verify again."),
  );
}
$("basic").addEventListener("click", () => {
  const basic = document.documentElement.classList.toggle("basic");
  $("basic").setAttribute("aria-pressed", String(basic));
});
