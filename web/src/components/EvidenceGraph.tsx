import type { EvidenceGraph, EvidenceNode } from "../lib/types";
import { Panel, EmptyState } from "./ui";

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
      className={`border rounded-sm px-3 py-2 min-w-[150px] bg-surface-raised transition-shadow ${
        active ? "animate-pulse" : ""
      }`}
      style={{
        borderColor: active ? "var(--color-signal)" : node.incident_count ? ring : "var(--color-line-strong)",
        boxShadow: active ? "0 0 0 1px var(--color-signal)" : "none",
      }}
    >
      <div className="flex items-center gap-1.5">
        <div className="font-mono text-[12px] text-ink truncate">{node.id}</div>
        {active ? <span className="w-1.5 h-1.5 rounded-full bg-signal shrink-0" aria-label="active now" /> : null}
      </div>
      <div className="text-[11px] text-ink-dim mt-0.5">
        {node.incident_count === 0
          ? "no findings yet"
          : `${node.incident_count} finding${node.incident_count === 1 ? "" : "s"} · ${node.open_count} open`}
      </div>
    </div>
  );
}

function Arrow({ label }: { label: string }) {
  return (
    <div className="flex flex-col items-center justify-center px-2 shrink-0">
      <svg width="28" height="12" viewBox="0 0 28 12" aria-hidden="true">
        <line x1="0" y1="6" x2="22" y2="6" stroke="var(--color-line-strong)" strokeWidth="1.5" />
        <path d="M22 2 L27 6 L22 10" fill="none" stroke="var(--color-line-strong)" strokeWidth="1.5" />
      </svg>
      <span className="text-[10px] text-ink-faint font-mono whitespace-nowrap">{label}</span>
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
    <Panel title="Evidence graph · tool chains and what they've found">
      {!hasAnything ? (
        <EmptyState>No arsenal chains defined yet.</EmptyState>
      ) : (
        <div className="flex flex-col gap-5">
          {graph.chains.map((chain) => (
            <div key={chain.chain_id}>
              <div className="text-[12px] text-ink-dim mb-2">{chain.description || chain.chain_id}</div>
              <div className="flex items-center overflow-x-auto pb-1">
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
              <div className="text-[12px] text-ink-dim mb-2">Standalone tools (not part of a defined chain)</div>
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
