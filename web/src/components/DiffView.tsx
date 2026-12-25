export function DiffView({ diff }: { diff: string }) {
  if (!diff.trim()) {
    return (
      <p className="text-ink-dim text-[12.5px] font-mono rounded-xl border border-line bg-bg px-4 py-3">
        No diff — candidate matches the current baseline.
      </p>
    );
  }
  const lines = diff.split("\n");
  return (
    <pre className="font-mono text-[11.5px] bg-bg border border-line rounded-xl p-3 overflow-x-auto leading-relaxed">
      {lines.map((line, i) => {
        let color = "var(--color-ink-dim)";
        let bgClass = "";
        if (line.startsWith("+") && !line.startsWith("+++")) {
          color = "var(--color-verify)";
          bgClass = "bg-verify/10";
        } else if (line.startsWith("-") && !line.startsWith("---")) {
          color = "var(--color-critical)";
          bgClass = "bg-critical/10";
        } else if (line.startsWith("@@")) {
          color = "var(--color-signal)";
          bgClass = "bg-signal/10";
        }
        return (
          <div key={i} className={`px-2 rounded-sm ${bgClass}`} style={{ color }}>
            {line || "\u00a0"}
          </div>
        );
      })}
    </pre>
  );
}
