// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import { playGlitchSound } from "../lib/audio";
import "../styles/home.css";

/** With a hash, the verify page opens on it instead of empty. */
export default function BackLink({ contentHash }: { contentHash?: string }) {
  return (
    <Link
      to={contentHash ? "/verify" : "/"}
      state={contentHash ? { contentHash } : undefined}
      className="back-link"
      onMouseEnter={() => playGlitchSound("blip")}
    >
      ← Back to verify
    </Link>
  );
}
