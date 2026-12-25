import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import type { ArsenalItem, EvidenceGraph, Incident, ToolEvent, WsEvent } from "../lib/types";
import { EmptyState, Panel, SeverityBar, StatusPill } from "../components/ui";
import { EvidenceGraphPanel } from "../components/EvidenceGraph";

const ACTIVE_WINDOW_MS = 4000;

const FACT_LABEL: Record<string, string> = {
  finding: "finding",
  friction: "friction",
  surface: "surface",
};

export function EvidenceView({
  lastEvent,
  liveToolEvents,
}: {
  lastEvent: WsEvent | null;
  liveToolEvents: ToolEvent[];
}) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [arsenal, setArsenal] = useState<ArsenalItem[]>([]);
  const [graph, setGraph] = useState<EvidenceGraph | null>(null);
  const [nowMs, setNowMs] = useState(0);

  const load = () => {
    api.getIncidents({ status: "open" }).then((d) => setIncidents(d as Incident[])).catch(() => {});
    api.listArsenal().then((d) => setArsenal(d as ArsenalItem[])).catch(() => {});
    api.evidenceGraph().then((d) => setGraph(d as EvidenceGraph)).catch(() => {});
  };
  useEffect(load, []);
  useEffect(() => {
    if (lastEvent?.type === "incident") load();
  }, [lastEvent]);

  const facts = useMemo(
    () => liveToolEvents.filter((e) => e.kind === "fact_discovered"),
    [liveToolEvents],
  );

  // Node highlight pulses decay after ACTIVE_WINDOW_MS; re-tick on an
  // interval while any fact is recent enough to still be "active" so the
  // pulse actually clears instead of sticking until the next WS message.
  useEffect(() => {
    if (facts.length === 0) return;
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [facts.length]);

  const activeNodeIds = useMemo(() => {
    const refNow = nowMs > 0 ? nowMs : Math.max(...facts.map((f) => f.ts * 1000), 0);
    const ids = new Set<string>();
    for (const f of facts) {
      if (refNow - f.ts * 1000 < ACTIVE_WINDOW_MS) {
        if (f.tool_id) ids.add(f.tool_id);
        if (f.parent_item_id) ids.add(f.parent_item_id);
      }
    }
    return ids;
  }, [facts, nowMs]);

  const byTarget = useMemo(() => {
    const groups = new Map<string, Incident[]>();
    for (const inc of incidents) {
      const list = groups.get(inc.target) ?? [];
      list.push(inc);
      groups.set(inc.target, list);
    }
    return groups;
  }, [incidents]);

  return (
    <div className="flex flex-col gap-4">
      {facts.length > 0 ? (
        <Panel title="Live facts · this pass">
          <ul className="flex flex-col gap-1.5 max-h-[160px] overflow-y-auto">
            {facts.slice(-15).reverse().map((f, i) => (
              <li key={i} className="flex items-baseline gap-2 text-[11.5px] font-mono">
                <span className="text-ink-faint w-16 shrink-0">
                  {new Date(f.ts * 1000).toLocaleTimeString()}
                </span>
                <StatusPill tone="signal">{FACT_LABEL[f.fact_type as string] ?? f.fact_type}</StatusPill>
                <span className="text-ink-dim shrink-0">{f.tool_id}</span>
                <span className="text-ink truncate flex-1">{f.summary}</span>
                {f.raw_ref ? (
                  <span
                    className="text-ink-faint shrink-0"
                    title={`Traced to raw tool output: ${f.raw_ref}`}
                  >
                    @line {f.raw_ref.split("line=")[1]}
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}
      <EvidenceGraphPanel graph={graph} activeNodeIds={activeNodeIds} />
      <div className="grid grid-cols-[1fr_280px] gap-4 items-start">
      <Panel title={`Open evidence · ${incidents.length}`}>
        {incidents.length === 0 ? (
          <EmptyState>No open findings. Run a probe pass to generate evidence.</EmptyState>
        ) : (
          <div className="flex flex-col gap-4">
            {[...byTarget.entries()].map(([target, items]) => (
              <div key={target}>
                <div className="font-mono text-[12px] text-ink-dim mb-1.5">{target}</div>
                <ul className="flex flex-col divide-y divide-line/60 border border-line rounded-sm">
                  {items.map((inc) => (
                    <li key={inc.incident_id} className="flex gap-3 px-3 py-2.5">
                      <SeverityBar severity={inc.severity} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-baseline gap-2">
                          <span className="font-mono text-[11.5px] text-ink-dim">{inc.vuln_class}</span>
                          <span className="font-mono text-[11px] text-ink-faint">{inc.incident_id}</span>
                        </div>
                        <div className="text-[13px] text-ink mt-0.5">{inc.title}</div>
                        {inc.affected_paths && inc.affected_paths.length > 1 ? (
                          <div className="text-[11.5px] text-ink-dim mt-1 font-mono truncate">
                            {inc.affected_paths.length} paths: {inc.affected_paths.slice(0, 3).join(", ")}
                            {inc.affected_paths.length > 3 ? "…" : ""}
                          </div>
                        ) : null}
                      </div>
                      <div className="shrink-0 text-[11px] text-ink-faint font-mono">
                        {inc.occurrence_count}×
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Active arsenal">
        {arsenal.length === 0 ? (
          <EmptyState>No arsenal items loaded.</EmptyState>
        ) : (
          <ul className="flex flex-col gap-2">
            {arsenal.map((item) => (
              <li key={item.id} className="border-b border-line/60 pb-2 last:border-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[12px] text-ink truncate">{item.id}</span>
                  <StatusPill tone="muted">{item.kind}</StatusPill>
                </div>
                <p className="text-[11.5px] text-ink-dim mt-1">{item.description}</p>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      </div>
    </div>
  );
}
