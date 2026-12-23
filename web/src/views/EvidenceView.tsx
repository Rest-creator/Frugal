import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import type { ArsenalItem, EvidenceGraph, Incident, WsEvent } from "../lib/types";
import { EmptyState, Panel, SeverityBar, StatusPill } from "../components/ui";
import { EvidenceGraphPanel } from "../components/EvidenceGraph";

export function EvidenceView({ lastEvent }: { lastEvent: WsEvent | null }) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [arsenal, setArsenal] = useState<ArsenalItem[]>([]);
  const [graph, setGraph] = useState<EvidenceGraph | null>(null);

  const load = () => {
    api.getIncidents({ status: "open" }).then((d) => setIncidents(d as Incident[])).catch(() => {});
    api.listArsenal().then((d) => setArsenal(d as ArsenalItem[])).catch(() => {});
    api.evidenceGraph().then((d) => setGraph(d as EvidenceGraph)).catch(() => {});
  };
  useEffect(load, []);
  useEffect(() => {
    if (lastEvent?.type === "incident") load();
  }, [lastEvent]);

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
      <EvidenceGraphPanel graph={graph} />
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
