// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

interface FileDropZoneProps {
  file: File | null;
  dragging: boolean;
  setDragging: (dragging: boolean) => void;
  setDragDropHint: (hint: string | null) => void;
  onDrop: (event: React.DragEvent) => void;
  inputRef: React.RefObject<HTMLInputElement | null>;
  onPick: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onBrowse: () => void;
  onOpenNative: () => void;
  dragDropHint: string | null;
}

/** Drop zone, native-picker button and the WSL drag-drop hint. */
export function FileDropZone({
  file,
  dragging,
  setDragging,
  setDragDropHint,
  onDrop,
  inputRef,
  onPick,
  onBrowse,
  onOpenNative,
  dragDropHint,
}: FileDropZoneProps) {
  return (
    <>
      <div
        onClick={onBrowse}
        onDragEnter={(e) => {
          // Surface the WSL/foreign-drag hint BEFORE the user releases.
          // Windows Explorer drags into webkit2gtk-under-WSLg arrive
          // without "Files" in dataTransfer.types — only "text/uri-list"
          // or empty — because the RDP drag bridge doesn't translate
          // CF_HDROP. Detecting at dragenter collapses the failure loop
          // from "drag, drop, fail, retry, fail, finally see banner" to
          // "drag, see banner, click picker".
          const types = Array.from(e.dataTransfer.types);
          if (!types.includes("Files")) {
            setDragDropHint(
              "Drag-drop from Windows Explorer can't reach the WSL window — " +
                "click the drop zone instead and use Ctrl+L in the picker to type " +
                "a path like /mnt/c/Users/<your-windows-name>/Documents/.",
            );
            setDragging(false);
          } else {
            setDragging(true);
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        style={{
          border: `1px dashed ${dragging ? "rgba(0,255,65,0.7)" : "rgba(0,255,65,0.28)"}`,
          background: dragging ? "rgba(0,255,65,0.06)" : "rgba(0,255,65,0.02)",
          padding: "2.5rem 1rem",
          textAlign: "center",
          cursor: "pointer",
          marginBottom: "1.5rem",
          transition: "all 0.15s",
        }}
      >
        <input
          ref={inputRef}
          type="file"
          onChange={onPick}
          onClick={(e) => e.stopPropagation()}
          style={{ display: "none" }}
        />
        {file ? (
          <div>
            <div style={{ fontSize: "0.85rem", color: "#00ff41", marginBottom: "0.4rem" }}>
              {file.name}
            </div>
            <div style={{ fontSize: "0.62rem", color: "rgba(0,255,65,0.45)" }}>
              {(file.size / 1024).toFixed(1)} KB · click to change
            </div>
          </div>
        ) : (
          <div
            style={{ fontSize: "0.72rem", color: "rgba(0,255,65,0.4)", letterSpacing: "0.08em" }}
          >
            DROP FILE HERE or click to browse
          </div>
        )}
      </div>
      {/* Native file picker — opens the GTK chooser under WSLg and the
          Win32 picker on Windows. Both can navigate to /mnt/c/Users/
          (or C:\) which the HTML <input> cannot. */}
      <div style={{ marginTop: "-1rem", marginBottom: "1.5rem", textAlign: "center" }}>
        <button
          type="button"
          onClick={onOpenNative}
          style={{
            background: "rgba(0,255,65,0.05)",
            border: "1px dashed rgba(0,255,65,0.3)",
            color: "rgba(0,255,65,0.8)",
            fontFamily: "var(--font-terminal)",
            fontSize: "0.6rem",
            letterSpacing: "0.1em",
            padding: "0.35rem 0.9rem",
            cursor: "pointer",
          }}
        >
          OPEN FILE…
        </button>
        <span style={{ marginLeft: "0.6rem", fontSize: "0.55rem", color: "rgba(0,255,65,0.4)" }}>
          (recommended on WSL — opens the native chooser)
        </span>
      </div>

      {dragDropHint && (
        <div
          style={{
            marginTop: "-1rem",
            marginBottom: "1.5rem",
            padding: "0.6rem 0.8rem",
            border: "1px solid rgba(255,165,0,0.35)",
            background: "rgba(255,165,0,0.06)",
            color: "rgba(255,200,120,0.9)",
            fontSize: "0.65rem",
            lineHeight: 1.5,
            letterSpacing: "0.04em",
          }}
        >
          {dragDropHint}
        </div>
      )}
    </>
  );
}
