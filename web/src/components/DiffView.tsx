export function DiffView({ diff }: { diff: string }) {
  if (!diff.trim()) {
    return <p className="text-ink-dim text-[12px] font-mono">No diff — candidate matches the current baseline.</p>;
  }
  const lines = diff.split("\n");
  return (
    <pre className="font-mono text-[11.5px] bg-bg border border-line rounded-sm p-3 overflow-x-auto leading-relaxed">
      {lines.map((line, i) => {
        let color = "var(--color-ink-dim)";
        if (line.startsWith("+") && !line.startsWith("+++")) color = "var(--color-verify)";
        else if (line.startsWith("-") && !line.startsWith("---")) color = "var(--color-critical)";
        else if (line.startsWith("@@")) color = "var(--color-signal)";
        return (
          <div key={i} style={{ color }}>
            {line || "\u00a0"}
          </div>
        );
      })}
    </pre>
  );
}
