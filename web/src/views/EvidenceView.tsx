import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import type { ArsenalItem, EvidenceGraph, Incident, ToolEvent, WsEvent } from "../lib/types";
import { EmptyState, PageHeader, Panel, SeverityBar, StatusPill } from "../components/ui";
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
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Stage 02 · Structured Telemetry"
        title="Evidence graph"
        description="Live tool-chain topology and deduplicated open findings grouped by target system."
      />

      {facts.length > 0 ? (
        <Panel title="Live facts · this pass" bodyClassName="px-6 py-3">
          <ul className="flex flex-col divide-y divide-line max-h-[180px] overflow-y-auto">
            {facts
              .slice(-15)
              .reverse()
              .map((f, i) => (
                <li key={i} className="flex items-baseline gap-2.5 py-2 text-[12px] font-mono">
                  <span className="text-ink-faint w-16 shrink-0 tabular-nums">
                    {new Date(f.ts * 1000).toLocaleTimeString()}
                  </span>
                  <StatusPill tone="signal">
                    {FACT_LABEL[f.fact_type as string] ?? f.fact_type}
                  </StatusPill>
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

      <div className="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-6 items-start">
        <Panel title={`Open evidence · ${incidents.length}`}>
          {incidents.length === 0 ? (
            <EmptyState>No open findings. Run a probe pass to generate evidence.</EmptyState>
          ) : (
            <div className="flex flex-col gap-5">
              {[...byTarget.entries()].map(([target, items]) => (
                <div key={target}>
                  <div className="font-mono text-[12px] text-ink-dim mb-2">{target}</div>
                  <ul className="flex flex-col divide-y divide-line border border-line rounded-xl bg-bg/50 overflow-hidden">
                    {items.map((inc) => (
                      <li key={inc.incident_id} className="flex gap-3.5 px-4 py-3.5">
                        <SeverityBar severity={inc.severity} />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-baseline gap-2">
                            <span className="font-mono text-[11.5px] text-ink-dim">
                              {inc.vuln_class}
                            </span>
                            <span className="font-mono text-[11px] text-ink-faint">
                              {inc.incident_id}
                            </span>
                          </div>
                          <div className="text-[13.5px] font-medium text-ink mt-0.5">
                            {inc.title}
                          </div>
                          {inc.affected_paths && inc.affected_paths.length > 1 ? (
                            <div className="text-[11.5px] text-ink-dim mt-1 font-mono truncate">
                              {inc.affected_paths.length} paths:{" "}
                              {inc.affected_paths.slice(0, 3).join(", ")}
                              {inc.affected_paths.length > 3 ? "…" : ""}
                            </div>
                          ) : null}
                        </div>
                        <div className="shrink-0 text-[11.5px] text-ink-faint font-mono tabular-nums">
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

        <Panel title="Active arsenal" bodyClassName="px-6 py-2">
          {arsenal.length === 0 ? (
            <EmptyState>No arsenal items loaded.</EmptyState>
          ) : (
            <ul className="flex flex-col divide-y divide-line">
              {arsenal.map((item) => (
                <li key={item.id} className="py-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-medium text-ink truncate">
                      {item.id}
                    </span>
                    <StatusPill tone="muted">{item.kind}</StatusPill>
                  </div>
                  <p className="text-[12px] text-ink-dim mt-1 leading-relaxed">
                    {item.description}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
