import type { EvidenceGraph, EvidenceNode } from "../lib/types";
import { EmptyState, Panel } from "./ui";

const SEVERITY_RING: Record<string, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-critical)",
  medium: "var(--color-caution)",
  low: "var(--color-muted)",
  info: "var(--color-muted)",
};

function Node({ node, active }: { node: EvidenceNode; active?: boolean }) {
  const ring = node.max_severity ? SEVERITY_RING[node.max_severity] : "var(--color-line-strong)";
  return (
    <div
      className={`border rounded-xl px-4 py-3 min-w-[164px] bg-surface-raised transition-all duration-150 ${
        active ? "animate-pulse" : ""
      }`}
      style={{
        borderColor: active
          ? "var(--color-signal)"
          : node.incident_count
            ? ring
            : "var(--color-line)",
        boxShadow: active ? "0 0 0 1px var(--color-signal)" : "none",
      }}
    >
      <div className="flex items-center gap-2">
        <div className="font-mono text-[12px] font-medium text-ink truncate">{node.id}</div>
        {active ? (
          <span className="w-1.5 h-1.5 rounded-full bg-signal shrink-0" aria-label="active now" />
        ) : null}
      </div>
      <div className="text-[11.5px] text-ink-dim mt-1 tabular-nums">
        {node.incident_count === 0
          ? "No findings yet"
          : `${node.incident_count} finding${node.incident_count === 1 ? "" : "s"} · ${node.open_count} open`}
      </div>
    </div>
  );
}

function Arrow({ label }: { label: string }) {
  return (
    <div className="flex flex-col items-center justify-center px-3 shrink-0">
      <svg width="32" height="12" viewBox="0 0 32 12" aria-hidden="true">
        <line x1="0" y1="6" x2="25" y2="6" stroke="var(--color-line-strong)" strokeWidth="1.25" />
        <path d="M25 2.5 L30.5 6 L25 9.5" fill="none" stroke="var(--color-line-strong)" strokeWidth="1.25" />
      </svg>
      <span className="text-[10.5px] text-ink-faint font-mono whitespace-nowrap mt-0.5">{label}</span>
    </div>
  );
}

export function EvidenceGraphPanel({
  graph,
  activeNodeIds,
}: {
  graph: EvidenceGraph | null;
  activeNodeIds?: Set<string>;
}) {
  if (!graph) return null;
  const hasAnything = graph.chains.length > 0 || graph.unchained.length > 0;
  const isActive = (id: string) => Boolean(activeNodeIds?.has(id));

  return (
    <Panel title="Tool chains" subtitle="Directed data flow and finding counts per node">
      {!hasAnything ? (
        <EmptyState>No arsenal chains defined yet.</EmptyState>
      ) : (
        <div className="flex flex-col gap-6">
          {graph.chains.map((chain) => (
            <div key={chain.chain_id}>
              <div className="text-[12.5px] text-ink-dim mb-2.5">
                {chain.description || chain.chain_id}
              </div>
              <div className="flex items-center overflow-x-auto pb-2">
                {chain.nodes.map((node, i) => (
                  <div key={node.id} className="flex items-center">
                    <Node node={node} active={isActive(node.id)} />
                    {chain.edges[i] ? <Arrow label={chain.edges[i].input_source} /> : null}
                  </div>
                ))}
              </div>
            </div>
          ))}

          {graph.unchained.length > 0 ? (
            <div>
              <div className="text-[12.5px] text-ink-dim mb-2.5">Standalone tools</div>
              <div className="flex gap-3 flex-wrap">
                {graph.unchained.map((node) => (
                  <Node key={node.id} node={node} active={isActive(node.id)} />
                ))}
              </div>
            </div>
          ) : null}
        </div>
      )}
    </Panel>
  );
}
