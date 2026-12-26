import { useMemo, useState } from "react";
import type { ArsenalToolItem, CyberTool, ToolsCatalogResponse } from "../lib/types";
import { api } from "../lib/api";
import { CheckIcon, CopyIcon, RefreshIcon } from "../components/Icons";

// Honest tri-state readiness for the badge. For Docker tools, "present" means the
// image is pulled but has NOT been run under the hardened sandbox yet — so it is
// deliberately NOT called "ready" until a smoke test proves it executes there.
function smokeBadge(
  tool: CyberTool,
): { tone: "signal" | "verify" | "critical" | "muted"; label: string } {
  switch (tool.smoke_status) {
    case "native":
      return { tone: "muted", label: "native" };
    case "verified":
      return { tone: "verify", label: "verified" };
    case "failed":
      return { tone: "critical", label: "sandbox failed" };
    case "unavailable":
      return { tone: "critical", label: "missing" };
    case "present":
    default:
      return tool.available
        ? { tone: "signal", label: "image present" }
        : { tone: "critical", label: "missing" };
  }
}
import {
  Button,
  EmptyState,
  MetricCard,
  PageHeader,
  Panel,
  StatusPill,
} from "../components/ui";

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
  const [verifying, setVerifying] = useState<Set<string>>(new Set());
  const [bulkVerifying, setBulkVerifying] = useState(false);

  async function verifyOne(toolId: string) {
    setVerifying((cur) => new Set(cur).add(toolId));
    try {
      await api.smokeTool(toolId);
      onRefresh(); // re-pull the catalog so the new smoke_status renders
    } catch {
      /* surfaced via the tool's status after refresh; nothing else to do here */
    } finally {
      setVerifying((cur) => {
        const next = new Set(cur);
        next.delete(toolId);
        return next;
      });
    }
  }

  async function verifyAll() {
    setBulkVerifying(true);
    try {
      await api.getToolsWithSmoke(); // runs every Docker tool under the sandbox server-side
      onRefresh();
    } catch {
      /* no-op; catalog refresh reflects whatever succeeded */
    } finally {
      setBulkVerifying(false);
    }
  }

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
  const verifiedCount = tools.filter(
    (t) => t.smoke_status === "verified" || t.smoke_status === "native",
  ).length;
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
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Arsenal Inventory"
        title="Tools & arsenal"
        description="Every native analyzer, sandboxed Docker scanner, and executable offensive module registered inside Frugal Scout."
        action={
          <>
            {catalog ? (
              <StatusPill tone={catalog.docker.available ? "verify" : "critical"} dot>
                docker: {catalog.docker.available ? catalog.docker.detail : "unavailable"}
              </StatusPill>
            ) : null}
            <Button
              variant="ghost"
              onClick={verifyAll}
              disabled={bulkVerifying || loading || !catalog?.docker.available}
              title="Run every Docker tool under the hardened sandbox (cap-drop=ALL, read-only, network=none)"
            >
              <CheckIcon className={`w-3.5 h-3.5 ${bulkVerifying ? "animate-pulse" : ""}`} />
              {bulkVerifying ? "Smoke-testing…" : "Verify all in sandbox"}
            </Button>
            <Button onClick={onRefresh} disabled={loading}>
              <RefreshIcon className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              {loading ? "Checking…" : "Re-check"}
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard label="Total tools" value={tools.length} />
        <MetricCard
          label="Sandbox-verified"
          value={
            <>
              {verifiedCount}
              <span className="text-ink-faint font-normal mx-1.5">/</span>
              {readyCount}
            </>
          }
          accent="verify"
        />
        <MetricCard
          label="Native / Docker"
          value={
            <>
              {nativeCount}
              <span className="text-ink-faint font-normal mx-1.5">/</span>
              {dockerCount}
            </>
          }
        />
        <MetricCard label="Arsenal modules" value={arsenal.length} accent="signal" />
      </div>

      <Panel
        title={`Registered cyber tools · ${filteredTools.length}`}
        action={
          <div className="flex flex-wrap gap-1 rounded-xl bg-bg p-1 border border-line">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                onClick={() => setFilter(f.id)}
                className={`px-2.5 py-1 text-[11.5px] font-medium rounded-lg transition-all duration-150 ${
                  filter === f.id
                    ? "bg-surface-raised text-ink shadow-sm border border-line"
                    : "text-ink-dim hover:text-ink border border-transparent"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        }
      >
        {!catalog ? (
          <EmptyState>Loading tool catalog…</EmptyState>
        ) : filteredTools.length === 0 ? (
          <EmptyState>No tools match the selected filter.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredTools.map((tool) => (
              <article
                key={tool.id}
                className="border border-line bg-surface-raised hover:bg-surface-hover hover:border-line-strong rounded-xl p-5 flex flex-col gap-3 transition-colors"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="font-display text-[15px] font-semibold tracking-[-0.02em] text-ink">
                      {tool.name}
                    </h3>
                    <div className="font-mono text-[11px] text-ink-faint mt-0.5">
                      {tool.id} · {tool.category}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <StatusPill tone={tool.runtime === "native" ? "muted" : "signal"}>
                      {tool.runtime}
                    </StatusPill>
                    {(() => {
                      const b = smokeBadge(tool);
                      return (
                        <StatusPill tone={b.tone} dot>
                          {b.label}
                        </StatusPill>
                      );
                    })()}
                  </div>
                </div>

                <p className="text-[13px] text-ink-dim leading-relaxed">{tool.description}</p>

                <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono pt-1">
                  <span className="text-ink-faint mr-0.5">targets</span>
                  {tool.target_types.map((tt) => (
                    <span
                      key={tt}
                      className="px-2 py-0.5 rounded-md bg-bg border border-line text-ink-dim"
                    >
                      {tt}
                    </span>
                  ))}
                  <span className="text-ink-faint ml-2 mr-0.5">source</span>
                  <span className="px-2 py-0.5 rounded-md bg-bg border border-line text-ink-dim">
                    {tool.source}
                  </span>
                </div>

                {tool.linked_arsenal_ids.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                    <span className="text-ink-faint mr-0.5">arsenal</span>
                    {tool.linked_arsenal_ids.map((aid) => (
                      <span
                        key={aid}
                        className="px-2 py-0.5 rounded-md bg-signal/10 border border-signal-dim text-signal"
                      >
                        {aid}
                      </span>
                    ))}
                  </div>
                ) : null}

                {!tool.available && tool.pull_cmd ? (
                  <div className="mt-1 bg-bg border border-critical-dim rounded-xl px-3 py-2 flex items-center justify-between gap-2">
                    <code className="font-mono text-[11px] text-ink-dim truncate">
                      {tool.pull_cmd}
                    </code>
                    <button
                      onClick={() => copyPull(tool)}
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-ink hover:text-white shrink-0"
                    >
                      {copiedId === tool.id ? (
                        <>
                          <CheckIcon className="w-3 h-3 text-verify" />
                          copied
                        </>
                      ) : (
                        <>
                          <CopyIcon className="w-3 h-3" />
                          copy
                        </>
                      )}
                    </button>
                  </div>
                ) : null}

                {tool.runtime === "docker" && tool.available ? (
                  <div className="mt-auto pt-1 flex items-center justify-between gap-3">
                    <div className="min-w-0 font-mono text-[11px] text-ink-faint truncate">
                      {tool.smoke
                        ? `${tool.smoke.ok ? "sandbox ✓" : "sandbox ✗"} ${
                            tool.smoke.detail ?? ""
                          }${tool.smoke.duration_ms != null ? ` · ${tool.smoke.duration_ms}ms` : ""}`
                        : "not yet run under the sandbox"}
                    </div>
                    <button
                      onClick={() => verifyOne(tool.id)}
                      disabled={verifying.has(tool.id) || bulkVerifying}
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-ink hover:text-white shrink-0 disabled:opacity-40"
                    >
                      <CheckIcon
                        className={`w-3 h-3 ${verifying.has(tool.id) ? "animate-pulse" : ""}`}
                      />
                      {verifying.has(tool.id) ? "testing…" : "verify in sandbox"}
                    </button>
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={`Executable offensive arsenal · ${arsenal.length}`} bodyClassName="px-6 py-2">
        {arsenal.length === 0 ? (
          <EmptyState>No active arsenal modules loaded.</EmptyState>
        ) : (
          <div className="flex flex-col divide-y divide-line">
            {arsenal.map((item: ArsenalToolItem) => {
              const isPathOnly = !item.target_types.includes("url") && item.target_types.includes("path");
              const firstPath = authorizedPaths[0];
              const disabled = passActive || (isPathOnly && !firstPath);
              return (
                <div
                  key={item.id}
                  className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[13px] font-medium text-ink">{item.id}</span>
                      <StatusPill tone="muted">{item.kind}</StatusPill>
                      <span className="font-mono text-[11px] text-ink-faint">v{item.version}</span>
                      <span className="font-mono text-[11px] text-ink-faint">{item.source}</span>
                    </div>
                    <p className="text-[13px] text-ink-dim mt-1 leading-relaxed">
                      {item.description}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-1.5 text-[11px] font-mono text-ink-faint">
                      <span>targets: {item.target_types.join(", ")}</span>
                      {item.angle_summary ? <span>angle: {item.angle_summary}</span> : null}
                      {item.tool_ids.length > 0 ? <span>tools: {item.tool_ids.join(", ")}</span> : null}
                    </div>
                  </div>
                  <Button
                    variant="default"
                    disabled={disabled}
                    onClick={() => onFireArsenal(item.id, isPathOnly ? firstPath : undefined)}
                  >
                    {isPathOnly && !firstPath
                      ? "Authorize codebase first"
                      : passActive
                        ? "Active…"
                        : isPathOnly
                          ? `Scan ${firstPath.split("/").filter(Boolean).pop()}`
                          : "Fire in Coordinator"}
                  </Button>
                </div>
              );
            })}
          </div>
        )}
      </Panel>
    </div>
  );
}
