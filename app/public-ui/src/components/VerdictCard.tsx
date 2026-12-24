// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** A verdict with its rows of detail, for the record and dataset pages. */
import { useEffect } from "react";
import { playGlitchSound } from "../lib/audio";
import type { VerdictDetail } from "../lib/types";
import type { VerdictCopy } from "../lib/verdictCopy";
import CopyButton from "./CopyButton";
import VerdictFrame from "./VerdictFrame";

export default function VerdictCard({
  copy,
  details = [],
}: {
  copy: VerdictCopy;
  details?: VerdictDetail[];
}) {
  const { word } = copy;
  useEffect(() => {
    playGlitchSound(word === "VALID" ? "success" : word === "INVALID" ? "fail" : "noise");
  }, [word]);

  return (
    <VerdictFrame copy={copy}>
      {details.length > 0 && (
        <dl className="verdict-rows">
          {details.map((d) => (
            <div key={d.key} data-status={d.status}>
              <dt>{d.key}</dt>
              <dd>
                {d.value}
                {d.copyable && <CopyButton text={d.value} />}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </VerdictFrame>
  );
}
