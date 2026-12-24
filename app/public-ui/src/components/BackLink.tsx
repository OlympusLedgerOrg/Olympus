// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import { playGlitchSound } from "../lib/audio";
import "../styles/home.css";

export default function BackLink() {
  return (
    <Link to="/" className="back-link" onMouseEnter={() => playGlitchSound("blip")}>
      ← Back to verify
    </Link>
  );
}
