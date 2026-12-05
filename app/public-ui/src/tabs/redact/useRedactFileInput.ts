// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState } from "react";
import { isTauri, tauriInvoke } from "../../lib/api";
import type { RedactHook } from "./hook";

/**
 * File-input plumbing for RedactTab: the Tauri `file-dropped` listener, the
 * path-based picker click, and the browser drop handler.
 *
 * Extracted unchanged from the component so the drag-drop effect keeps its
 * register-once-on-mount / unregister-on-unmount timing.
 */
export function useRedactFileInput(hook: RedactHook) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  // ── Tauri native drag-drop ─────────────────────────────────────────────────
  // Register once on mount; unregister on unmount.
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<{ path: string; name: string }>("file-dropped", (event) => {
          void hook.onFilePath(event.payload.path, event.payload.name);
        }),
      )
      .then((fn) => {
        // If the component unmounted before registration resolved, the cleanup
        // already ran (with unlisten still undefined); detach immediately so
        // the listener can't leak into the next mount.
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ── File-picker click (Tauri: path-only; browser: bytes) ──────────────────
  const handlePickerClick = useCallback(async () => {
    if (isTauri()) {
      const result = await tauriInvoke<{ name: string; path: string } | null>("pick_file_path", {});
      if (result) void hook.onFilePath(result.path, result.name);
    } else {
      fileRef.current?.click();
    }
  }, [hook]);

  // ── Browser drop zone (skip in Tauri — native event handles it) ───────────
  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragging(false);
      if (isTauri()) return; // handled by native file-dropped event
      const f = e.dataTransfer.files?.[0];
      if (f) void hook.onFile(f);
    },
    [hook],
  );

  return { fileRef, dragging, setDragging, handlePickerClick, onDrop };
}
