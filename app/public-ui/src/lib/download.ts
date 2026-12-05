// SPDX-License-Identifier: Apache-2.0

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  // The anchor MUST be in the document for the click to register a download
  // inside the Tauri WebView2 runtime — a detached <a>.click() is silently
  // dropped there (works in dev-browser Chrome, fails in the bundled app).
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
