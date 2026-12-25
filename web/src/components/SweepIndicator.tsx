/**
 * The cockpit's one deliberate motion moment: an arc sweeps only while a
 * probe pass is actually in flight. When idle it holds still at a resting
 * position — motion here is ground truth about system state, not decoration.
 */
export function SweepIndicator({ active, size = 24 }: { active: boolean; size?: number }) {
  const r = size / 2 - 3;
  const c = size / 2;
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }} aria-hidden="true">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={c}
          cy={c}
          r={r}
          fill="none"
          stroke={active ? "var(--color-signal-dim)" : "var(--color-line-strong)"}
          strokeWidth="1.25"
        />
        <circle
          cx={c}
          cy={c}
          r={active ? 1.75 : 1.5}
          fill={active ? "var(--color-signal)" : "var(--color-ink-faint)"}
        />
        {active ? (
          <path
            d={`M ${c} ${c} L ${c} ${c - r}`}
            stroke="var(--color-signal)"
            strokeWidth="1.75"
            strokeLinecap="round"
            style={{
              transformOrigin: `${c}px ${c}px`,
              animation: "sweep-rotate 1.6s linear infinite",
            }}
          />
        ) : null}
      </svg>
      <style>{`
        @keyframes sweep-rotate {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}
