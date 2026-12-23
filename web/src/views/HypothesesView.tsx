import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { UpgradeRequest } from "../lib/types";
import { EmptyState, Panel, StatusPill } from "../components/ui";

export function HypothesesView() {
  const [signals, setSignals] = useState<UpgradeRequest[]>([]);

  useEffect(() => {
    api.listUpgrades().then((d) => setSignals(d as UpgradeRequest[])).catch(() => {});
  }, []);

  return (
    <div className="flex flex-col gap-4">
      <Panel title="Hypothesis engine — not yet wired">
        <p className="text-ink-dim text-[12.5px] leading-relaxed mb-2">
          This stage will take the Evidence Graph, ask a grounded LLM copilot
          for follow-up tests worth running against the current target, and
          let you dispatch an approved one straight back into the
          Coordinator as a deterministic probe. That round trip doesn't
          exist yet — it needs the Coordinator to stream per-fact events the
          copilot can reason over, which Stage 1 doesn't emit today.
        </p>
        <p className="text-ink-faint text-[11.5px]">
          What's below is real data: the friction signals Scout has already
          recorded against this arsenal — the same queue Forge's Upgrade
          Queue evaluates into code-level IGM candidates. It's the closest
          thing that exists today to "what should we look at next," but it's
          about Frugal's own detectors, not a next test to run on the
          target — switch to Forge to act on one.
        </p>
      </Panel>

      <Panel title={`Open friction signals · ${signals.length}`}>
        {signals.length === 0 ? (
          <EmptyState>No open friction signals.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {signals.map((s) => (
              <li key={s.request_id} className="py-2.5">
                <div className="flex items-baseline gap-2">
                  <span className="font-mono text-[11.5px] text-ink-dim">{s.request_id}</span>
                  <StatusPill tone="muted">{s.friction_type}</StatusPill>
                </div>
                <div className="text-[12.5px] text-ink mt-1">{s.arsenal_item_id}</div>
                <div className="text-[11.5px] text-ink-dim mt-0.5 truncate">{s.evidence_summary}</div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
