import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ApiError, getDataset, verifyDataset } from "../lib/api";
import BackLink from "../components/BackLink";
import VerdictCard from "../components/VerdictCard";
import CopyButton from "../components/CopyButton";
import type { VerdictDetail } from "../lib/types";
import { describeDataset, shortRoot } from "../lib/verdictCopy";

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  return `${(bytes / Math.pow(1024, i)).toFixed(i > 0 ? 1 : 0)} ${units[i]}`;
}

export default function DatasetPage() {
  const { dataset_id } = useParams<{ dataset_id: string }>();

  const detailQuery = useQuery({
    queryKey: ["dataset-detail", dataset_id],
    queryFn: () => getDataset(dataset_id!),
    enabled: !!dataset_id,
  });

  const verifyQuery = useQuery({
    queryKey: ["dataset-verify", dataset_id],
    queryFn: () => verifyDataset(dataset_id!),
    enabled: !!dataset_id,
  });

  if (detailQuery.isLoading || verifyQuery.isLoading) {
    return (
      <div className="home page-message" role="status">
        <p>Loading dataset…</p>
      </div>
    );
  }

  if (detailQuery.error || !detailQuery.data) {
    // 501 is the server's answer for a route this build does not contain.
    const absent = detailQuery.error instanceof ApiError && detailQuery.error.status === 501;
    return (
      <div className="home page-message">
        <h1>{absent ? "Datasets are not in this build" : "This dataset could not be loaded"}</h1>
        <p>
          {absent
            ? "This node has no dataset service, so there is nothing to look up here."
            : detailQuery.error instanceof Error
              ? detailQuery.error.message
              : "The node returned no dataset."}
        </p>
        <BackLink />
      </div>
    );
  }

  const ds = detailQuery.data;
  const vr = verifyQuery.data;

  const verifyDetails: VerdictDetail[] = [];
  if (vr) {
    if (vr.commit_id_valid !== null) {
      verifyDetails.push({
        key: "Commit ID Valid",
        value: vr.commit_id_valid ? "Yes" : "No",
        status: vr.commit_id_valid ? "ok" : "err",
      });
    }
    if (vr.signature_valid !== null) {
      verifyDetails.push({
        key: "Signature Valid",
        value: vr.signature_valid ? "Yes" : "No",
        status: vr.signature_valid ? "ok" : "err",
      });
    }
    if (vr.chain_valid !== null) {
      verifyDetails.push({
        key: "Chain Valid",
        value: vr.chain_valid ? "Yes" : "No",
        status: vr.chain_valid ? "ok" : "err",
      });
    }
    if (vr.rfc3161_valid !== null) {
      verifyDetails.push({
        key: "RFC 3161 Timestamp",
        value: vr.rfc3161_valid ? "Valid" : "Invalid",
        status: vr.rfc3161_valid ? "ok" : "err",
      });
    }
    if (vr.key_revoked !== null) {
      verifyDetails.push({
        key: "Key Revoked",
        value: vr.key_revoked ? "Yes" : "No",
        status: vr.key_revoked ? "err" : "ok",
      });
    }
    for (const [k, v] of Object.entries(vr.checks)) {
      if (!["commit_id_valid", "signature_valid", "chain_valid", "rfc3161_valid"].includes(k)) {
        verifyDetails.push({
          key: k.replace(/_/g, " "),
          value: v ? "Pass" : "Fail",
          status: v ? "ok" : "err",
        });
      }
    }
  }

  const proofBundle = vr
    ? JSON.stringify(
        {
          dataset_id: ds.dataset_id,
          verified: vr.verified,
          checks: vr.checks,
          merkle_proof: vr.merkle_proof,
          zk_proof: vr.zk_proof,
        },
        null,
        2,
      )
    : null;

  return (
    <div className="home">
      <BackLink />

      <header className="page-head">
        <h1>{ds.dataset_name}</h1>
        <p>
          Version {ds.dataset_version} · {ds.license_spdx}
        </p>
      </header>

      <VerdictCard copy={describeDataset(vr ?? null)} details={verifyDetails} />

      <dl className="verdict-rows page-block">
        <div>
          <dt>Dataset ID</dt>
          <dd>
            {ds.dataset_id}
            <CopyButton text={ds.dataset_id} />
          </dd>
        </div>
        <div>
          <dt>Commit ID</dt>
          <dd>
            {ds.commit_id}
            <CopyButton text={ds.commit_id} />
          </dd>
        </div>
        <div>
          <dt>Source</dt>
          <dd>
            {/^https?:\/\//i.test(ds.source_uri) ? (
              <a href={ds.source_uri} target="_blank" rel="noopener noreferrer">
                {ds.source_uri}
              </a>
            ) : (
              ds.source_uri
            )}
          </dd>
        </div>
        <div>
          <dt>Committed</dt>
          <dd>{new Date(ds.epoch).toLocaleString()}</dd>
        </div>
      </dl>

      <section className="page-block" aria-label="Files">
        <h2>
          {ds.files.length} {ds.files.length === 1 ? "file" : "files"}
        </h2>
        {ds.files.length > 0 && (
          <div className="page-table">
            <table>
              <thead>
                <tr>
                  <th scope="col">Path</th>
                  <th scope="col">Size</th>
                  <th scope="col">Hash</th>
                </tr>
              </thead>
              <tbody>
                {ds.files.map((f) => (
                  <tr key={f.path}>
                    <td>{f.path}</td>
                    <td>{formatBytes(f.byte_size)}</td>
                    <td title={f.content_hash}>{shortRoot(f.content_hash)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {proofBundle && (
        <details className="page-raw">
          <summary>The node's answer, as JSON</summary>
          <pre>{proofBundle}</pre>
        </details>
      )}
    </div>
  );
}
