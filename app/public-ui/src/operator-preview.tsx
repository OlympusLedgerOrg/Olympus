// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import OperatorPreview from "./components/OperatorPreview";
import SkinSelector from "./components/SkinSelector";
import { SkinProvider } from "./skins/SkinProvider";
import "./index.css";

const root = document.getElementById("operator-preview");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <SkinProvider>
        <main
          className="ods-page"
          style={{ padding: "1.5rem max(1.25rem, calc(50% - 55rem)) 4rem" }}
        >
          <SkinSelector />
          <OperatorPreview />
        </main>
      </SkinProvider>
    </StrictMode>,
  );
}
