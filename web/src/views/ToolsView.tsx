import { useMemo, useState } from "react";
import type { ArsenalToolItem, CyberTool, ToolsCatalogResponse } from "../lib/types";
import { Button, EmptyState, Panel, StatusPill } from "../components/ui";

type FilterId = "all" | "ready" | "native" | "docker" | "url" | "codebase";

const FILTERS: { id: FilterId; label: string }[] = [
  { id: "all", label: "All" },
  { id: "ready", label: "Ready" },
  { id: "native", label: "Native" },
  { id: "docker", label: "Docker" },
  { id: "url", label: "Web (URL)" },
  { id: "codebase", label: "Codebase" },
];

export function ToolsView({
  catalog,
  loading,
  onRefresh,
  passActive,
  authorizedPaths,
  onFireArsenal,
}: {
  catalog: ToolsCatalogResponse | null;
  loading: boolean;
  onRefresh: () => void;
  passActive: boolean;
  authorizedPaths: string[];
  onFireArsenal: (itemId: string, target?: string) => void;
}) {
  const [filter, setFilter] = useState<FilterId>("all");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const tools = useMemo(() => catalog?.tools ?? [], [catalog]);
  const arsenal = useMemo(() => catalog?.arsenal ?? [], [catalog]);

  const filteredTools = useMemo(() => {
    return tools.filter((t: CyberTool) => {
      if (filter === "ready") return t.available;
      if (filter === "native") return t.runtime === "native";
      if (filter === "docker") return t.runtime === "docker";
      if (filter === "url") return t.target_types.includes("url");
      if (filter === "codebase") return t.target_types.includes("codebase");
      return true;
    });
  }, [tools, filter]);

  const readyCount = tools.filter((t) => t.available).length;
  const nativeCount = tools.filter((t) => t.runtime === "native").length;
  const dockerCount = tools.filter((t) => t.runtime === "docker").length;

  function copyPull(tool: CyberTool) {
    if (!tool.pull_cmd) return;
    navigator.clipboard?.writeText(tool.pull_cmd).then(() => {
      setCopiedId(tool.id);
      setTimeout(() => setCopiedId((cur) => (cur === tool.id ? null : cur)), 1500);
    });
  }

  return (
    <div className="flex flex-col gap-4">
      <Panel
        title="Cyber tools & offensive arsenal"
        action={
          <div className="flex items-center gap-2">
            {catalog ? (
              <StatusPill tone={catalog.docker.available ? "verify" : "critical"}>
                docker: {catalog.docker.available ? catalog.docker.detail : "unavailable"}
              </StatusPill>
            ) : null}
            <Button onClick={onRefresh} disabled={loading}>
              {loading ? "Checking…" : "Re-check availability"}
            </Button>
          </div>
        }
      >
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
          <div className="border border-line rounded-sm bg-surface-raised px-3 py-2">
            <div className="text-[11px] text-ink-dim">Total tools</div>
            <div className="font-mono text-[18px] text-ink">{tools.length}</div>
          </div>
          <div className="border border-line rounded-sm bg-surface-raised px-3 py-2">
            <div className="text-[11px] text-ink-dim">Ready now</div>
            <div className="font-mono text-[18px] text-verify">{readyCount}</div>
          </div>
          <div className="border border-line rounded-sm bg-surface-raised px-3 py-2">
            <div className="text-[11px] text-ink-dim">Native / Docker</div>
            <div className="font-mono text-[18px] text-ink">
              {nativeCount} <span className="text-ink-faint">/</span> {dockerCount}
            </div>
          </div>
          <div className="border border-line rounded-sm bg-surface-raised px-3 py-2">
            <div className="text-[11px] text-ink-dim">Arsenal modules</div>
            <div className="font-mono text-[18px] text-signal">{arsenal.length}</div>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              onClick={() => setFilter(f.id)}
              className={`px-2.5 py-1 text-[11.5px] font-mono rounded-sm border transition-colors ${
                filter === f.id
                  ? "border-signal-dim bg-signal/10 text-signal"
                  : "border-line-strong text-ink-dim hover:text-ink"
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </Panel>

      <Panel title={`Registered cyber tools · ${filteredTools.length}`}>
        {!catalog ? (
          <EmptyState>Loading tool catalog…</EmptyState>
        ) : filteredTools.length === 0 ? (
          <EmptyState>No tools match the selected filter.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {filteredTools.map((tool) => (
              <article
                key={tool.id}
                className="border border-line-strong bg-surface-raised rounded-sm p-4 flex flex-col gap-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="font-display text-[14px] text-ink font-medium">{tool.name}</h3>
                    <div className="font-mono text-[11px] text-ink-faint mt-0.5">
                      {tool.id} · {tool.category}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <StatusPill tone={tool.runtime === "native" ? "muted" : "signal"}>
                      {tool.runtime}
                    </StatusPill>
                    <StatusPill tone={tool.available ? "verify" : "critical"}>
                      {tool.available ? "ready" : "missing image"}
                    </StatusPill>
                  </div>
                </div>

                <p className="text-[12.5px] text-ink-dim leading-relaxed">{tool.description}</p>

                <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                  <span className="text-ink-faint">source:</span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-bg border border-line text-ink-dim">
                    {tool.source}
                  </span>
                  <span className="text-ink-faint ml-1">targets:</span>
                  {tool.target_types.map((tt) => (
                    <span
                      key={tt}
                      className="px-1.5 py-0.5 rounded-sm bg-bg border border-line text-ink-dim"
                    >
                      {tt}
                    </span>
                  ))}
                </div>

                {tool.linked_arsenal_ids.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                    <span className="text-ink-faint">arsenal:</span>
                    {tool.linked_arsenal_ids.map((aid) => (
                      <span
                        key={aid}
                        className="px-1.5 py-0.5 rounded-sm bg-signal/5 border border-signal-dim/50 text-signal"
                      >
                        {aid}
                      </span>
                    ))}
                  </div>
                ) : null}

                {!tool.available && tool.pull_cmd ? (
                  <div className="mt-1 bg-bg border border-critical-dim/50 rounded-sm px-2.5 py-1.5 flex items-center justify-between gap-2">
                    <code className="font-mono text-[11px] text-ink-dim truncate">{tool.pull_cmd}</code>
                    <button
                      onClick={() => copyPull(tool)}
                      className="font-mono text-[11px] text-signal hover:underline shrink-0"
                    >
                      {copiedId === tool.id ? "copied" : "copy"}
                    </button>
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={`Executable offensive arsenal · ${arsenal.length}`}>
        {arsenal.length === 0 ? (
          <EmptyState>No active arsenal modules loaded.</EmptyState>
        ) : (
          <div className="flex flex-col divide-y divide-line/60">
            {arsenal.map((item: ArsenalToolItem) => (
              <div key={item.id} className="py-3 flex items-start justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[13px] text-ink">{item.id}</span>
                    <StatusPill tone="muted">{item.kind}</StatusPill>
                    <span className="font-mono text-[11px] text-ink-faint">v{item.version}</span>
                    <span className="font-mono text-[11px] text-ink-faint">
                      {item.source}
                    </span>
                  </div>
                  <p className="text-[12.5px] text-ink-dim mt-1">{item.description}</p>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-1.5 text-[11px] font-mono text-ink-faint">
                    <span>targets: {item.target_types.join(", ")}</span>
                    {item.angle_summary ? <span>angle: {item.angle_summary}</span> : null}
                    {item.tool_ids.length > 0 ? (
                      <span>tools: {item.tool_ids.join(", ")}</span>
                    ) : null}
                  </div>
                </div>
                {(() => {
                  const isPathOnly = !item.target_types.includes("url") && item.target_types.includes("path");
                  const firstPath = authorizedPaths[0];
                  const disabled = passActive || (isPathOnly && !firstPath);
                  return (
                    <Button
                      variant="primary"
                      disabled={disabled}
                      onClick={() => onFireArsenal(item.id, isPathOnly ? firstPath : undefined)}
                    >
                      {isPathOnly && !firstPath
                        ? "Authorize a codebase first"
                        : passActive
                          ? "Active…"
                          : isPathOnly
                            ? `Scan ${firstPath.split("/").filter(Boolean).pop()}`
                            : "Fire in Coordinator"}
                    </Button>
                  );
                })()}
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
