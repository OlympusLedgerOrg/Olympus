import type { FC } from "react";

interface HashRevealProps {
  hash: string | null;
  label?: string;
}

const HashReveal: FC<HashRevealProps> = ({ hash, label = "BLAKE3_DIGEST" }) => {
  if (!hash) return null;

  return (
    <div
      style={{
        fontFamily: "var(--font-terminal)",
        fontSize: "0.7rem",
        wordBreak: "break-all",
        letterSpacing: "0.06em",
        padding: "0.6rem 0.75rem",
        background: "color-mix(in srgb, var(--accent) 4%, transparent)",
        border: "1px solid var(--border-2)",
        borderRadius: 2,
        color: "var(--accent)",
        textShadow: "var(--text-glow)",
      }}
      aria-label="BLAKE3 hash"
    >
      <span
        style={{
          opacity: 0.75,
          fontSize: "0.6rem",
          display: "block",
          marginBottom: "0.2rem",
          letterSpacing: "0.1em",
        }}
      >
        {label}
      </span>
      <span key={hash} className="hash-reveal-text">
        {hash}
      </span>
    </div>
  );
};

export default HashReveal;
