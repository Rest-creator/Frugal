import { useEffect, useMemo, useRef, useState } from "react";
import type { ArsenalToolItem, Incident, Severity, ToolEvent } from "../lib/types";
import { BarChartIcon, TerminalIcon } from "./Icons";
import { EmptyState, Panel, SeverityBar, StatusPill } from "./ui";

type LaneStatus = "running" | "completed" | "error" | "timeout" | "queued";
type PanelView = "graph" | "stream";
type GraphScope = "all" | "target";

interface Lane {
  key: string;
  id: string;
  target?: string;
  status: LaneStatus;
  startTs?: number;
  elapsedMs?: number;
  facts: number;
}

interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface ToolBarDatum {
  toolId: string;
  counts: SeverityCounts;
  totalFindings: number;
  score: number;
  status: LaneStatus | "idle";
  durationMs: number | null;
  incidents: Incident[];
}

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_META: Record<
  Severity,
  { label: string; weight: number; barColor: string; textClass: string; pillTone: "critical" | "signal" | "muted" }
> = {
  critical: {
    label: "Critical",
    weight: 4,
    barColor: "var(--color-critical)",
    textClass: "text-critical",
    pillTone: "critical",
  },
  high: {
    label: "High",
    weight: 3,
    barColor: "var(--color-signal)",
    textClass: "text-signal",
    pillTone: "signal",
  },
  medium: {
    label: "Medium",
    weight: 2,
    barColor: "var(--color-caution)",
    textClass: "text-caution",
    pillTone: "signal",
  },
  low: {
    label: "Low",
    weight: 1,
    barColor: "rgba(255, 255, 255, 0.42)",
    textClass: "text-ink-dim",
    pillTone: "muted",
  },
  info: {
    label: "Info",
    weight: 0.5,
    barColor: "rgba(255, 255, 255, 0.22)",
    textClass: "text-ink-faint",
    pillTone: "muted",
  },
};

function laneTone(status: LaneStatus): "signal" | "verify" | "critical" | "muted" {
  if (status === "running") return "signal";
  if (status === "completed") return "verify";
  if (status === "queued") return "muted";
  return "critical";
}

function shortHost(target: string | undefined) {
  if (!target) return "";
  try {
    return new URL(target).hostname;
  } catch {
    return target;
  }
}

function normTarget(value: string | null | undefined) {
  return (value ?? "").trim().replace(/\/+$/, "").toLowerCase();
}

function formatDuration(ms: number) {
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

function formatScore(score: number) {
  return Number.isInteger(score) ? String(score) : score.toFixed(1);
}

function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function calcScore(counts: SeverityCounts) {
  return (
    counts.critical * SEVERITY_META.critical.weight +
    counts.high * SEVERITY_META.high.weight +
    counts.medium * SEVERITY_META.medium.weight +
    counts.low * SEVERITY_META.low.weight +
    counts.info * SEVERITY_META.info.weight
  );
}

function statusPriority(status: LaneStatus | "idle") {
  if (status === "running") return 3;
  if (status === "error" || status === "timeout") return 2;
  if (status === "completed") return 1;
  return 0;
}

function logTone(text: string | undefined) {
  if (!text) return "var(--color-ink-dim)";
  if (text.startsWith("✓")) return "var(--color-verify)";
  if (text.startsWith("✖")) return "var(--color-critical)";
  if (text.startsWith("⏱") || text.startsWith("📦")) return "var(--color-caution)";
  return "var(--color-ink-dim)";
}

export function ToolCoordinator({
  events,
  target,
  incidents = [],
  arsenalItems = [],
  selectedTarget = null,
}: {
  events: ToolEvent[];
  target?: string | null;
  incidents?: Incident[];
  arsenalItems?: ArsenalToolItem[];
  selectedTarget?: string | null;
}) {
  const [filterKey, setFilterKey] = useState<string | null>(null);
  const [panelView, setPanelView] = useState<PanelView>("graph");
  const [graphScope, setGraphScope] = useState<GraphScope>("all");
  const [selectedToolId, setSelectedToolId] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);

  const arsenalToolMap = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const item of arsenalItems) {
      map.set(item.id, item.tool_ids ?? []);
    }
    return map;
  }, [arsenalItems]);

  const { lanes, multiTarget, anyRunning } = useMemo(() => {
    const map = new Map<string, Lane>();
    const targetsSeen = new Set<string>();
    for (const ev of events) {
      const id = ev.sub_item_id || ev.item_id;
      if (!id) continue;
      const evTarget = ev.target ? String(ev.target) : undefined;
      if (evTarget) targetsSeen.add(shortHost(evTarget));
      const host = evTarget ? shortHost(evTarget) : "";
      const key = `${host}::${id}`;
      if (ev.kind === "tool_start") {
        map.set(key, { key, id, target: evTarget, status: "running", startTs: ev.ts, facts: 0 });
      } else if (ev.kind === "tool_done") {
        const prev = map.get(key);
        map.set(key, {
          key,
          id,
          target: evTarget ?? prev?.target,
          status: ev.timed_out ? "timeout" : ev.ok ? "completed" : "error",
          elapsedMs: ev.elapsed_ms,
          facts: prev?.facts ?? 0,
        });
      } else if (ev.kind === "fact_discovered" && ev.tool_id) {
        const factKey = `${host}::${ev.tool_id}`;
        const existing = map.get(factKey);
        if (existing) existing.facts += 1;
      }
    }
    return {
      lanes: map,
      multiTarget: targetsSeen.size > 1,
      anyRunning: [...map.values()].some((l) => l.status === "running"),
    };
  }, [events]);

  const activeLane = filterKey ? lanes.get(filterKey) ?? null : null;

  useEffect(() => {
    if (!anyRunning) return;
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [anyRunning]);

  const effectiveScope: GraphScope = graphScope === "target" && selectedTarget ? "target" : "all";

  const scopedIncidents = useMemo(() => {
    if (effectiveScope === "all" || !selectedTarget) return incidents;
    const wanted = normTarget(selectedTarget);
    return incidents.filter((inc) => normTarget(inc.target) === wanted);
  }, [incidents, effectiveScope, selectedTarget]);

  const { bars, totals, maxScore } = useMemo(() => {
    const byTool = new Map<string, ToolBarDatum>();
    const ensure = (toolId: string): ToolBarDatum => {
      const existing = byTool.get(toolId);
      if (existing) return existing;
      const created: ToolBarDatum = {
        toolId,
        counts: emptyCounts(),
        totalFindings: 0,
        score: 0,
        status: "idle",
        durationMs: null,
        incidents: [],
      };
      byTool.set(toolId, created);
      return created;
    };

    const overall = emptyCounts();
    for (const inc of scopedIncidents) {
      const id = inc.tool_id || "unknown";
      const entry = ensure(id);
      const sev: Severity = SEVERITY_ORDER.includes(inc.severity) ? inc.severity : "info";
      entry.counts[sev] += 1;
      entry.totalFindings += 1;
      entry.incidents.push(inc);
      overall[sev] += 1;
    }

    for (const lane of lanes.values()) {
      const mapped = arsenalToolMap.get(lane.id);
      const toolIds = mapped && mapped.length > 0 ? mapped : [lane.id];
      const liveMs =
        lane.status === "running" && lane.startTs && nowMs > 0
          ? Math.max(0, (nowMs / 1000 - lane.startTs) * 1000)
          : lane.elapsedMs ?? null;
      for (const tid of toolIds) {
        const entry = ensure(tid);
        if (statusPriority(lane.status) > statusPriority(entry.status)) {
          entry.status = lane.status;
        }
        if (liveMs != null) {
          entry.durationMs = entry.durationMs == null ? liveMs : Math.max(entry.durationMs, liveMs);
        }
      }
    }

    const list = [...byTool.values()].map((entry) => {
      entry.score = calcScore(entry.counts);
      entry.incidents.sort(
        (a, b) =>
          SEVERITY_META[b.severity].weight - SEVERITY_META[a.severity].weight ||
          b.occurrence_count - a.occurrence_count,
      );
      return entry;
    });

    list.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (b.totalFindings !== a.totalFindings) return b.totalFindings - a.totalFindings;
      const aRun = a.status === "running" ? 1 : 0;
      const bRun = b.status === "running" ? 1 : 0;
      if (bRun !== aRun) return bRun - aRun;
      return a.toolId.localeCompare(b.toolId);
    });

    const highest = Math.max(1, ...list.map((d) => d.score));
    return { bars: list, totals: overall, maxScore: highest };
  }, [scopedIncidents, lanes, arsenalToolMap, nowMs]);

  const highlightedToolIds = useMemo(() => {
    if (!activeLane) return new Set<string>();
    const mapped = arsenalToolMap.get(activeLane.id);
    return new Set<string>(mapped && mapped.length > 0 ? mapped : [activeLane.id]);
  }, [activeLane, arsenalToolMap]);

  const selectedTool = useMemo(() => {
    if (!selectedToolId) return null;
    return bars.find((b) => b.toolId === selectedToolId) ?? null;
  }, [bars, selectedToolId]);

  const logLines = events.filter((e) => {
    if (e.kind !== "log" && e.kind !== "tool_stdout") return false;
    if (!activeLane) return true;
    const matchesTool =
      e.item_id === activeLane.id || e.sub_item_id === activeLane.id || e.tool_id === activeLane.id;
    const laneHost = shortHost(activeLane.target);
    const matchesHost = !laneHost || !e.target || shortHost(String(e.target)) === laneHost;
    return matchesTool && matchesHost;
  });

  useEffect(() => {
    if (panelView === "stream") {
      scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
    }
  }, [logLines.length, panelView]);

  const streamLabel = activeLane
    ? `${activeLane.id}${multiTarget && activeLane.target ? ` @ ${shortHost(activeLane.target)}` : ""}`
    : "all tools";

  const midScore = maxScore / 2;

  return (
    <div className="flex flex-col gap-6">
      <Panel
        title="Active tool lanes"
        subtitle={
          lanes.size > 0
            ? "Select a lane to highlight its tool bar and filter raw output"
            : undefined
        }
        action={
          activeLane ? (
            <button
              onClick={() => setFilterKey(null)}
              className="text-[11.5px] font-mono text-ink-dim hover:text-ink transition-colors"
            >
              Show all lanes
            </button>
          ) : null
        }
      >
        {lanes.size === 0 ? (
          <p className="text-ink-dim text-[13px] py-2">
            No tool activity in this session yet — launch a hunt or run a pass above.
          </p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
            {[...lanes.values()].map((lane) => {
              const live =
                lane.status === "running" && lane.startTs && nowMs > 0
                  ? Math.max(0, nowMs / 1000 - lane.startTs)
                  : null;
              const duration = live != null ? live * 1000 : lane.elapsedMs;
              const selected = filterKey === lane.key;
              return (
                <button
                  key={lane.key}
                  onClick={() => {
                    const nextKey = selected ? null : lane.key;
                    setFilterKey(nextKey);
                    if (nextKey) {
                      const mapped = arsenalToolMap.get(lane.id);
                      setSelectedToolId(mapped && mapped.length === 1 ? mapped[0] : lane.id);
                    }
                  }}
                  className={`text-left border rounded-xl p-4 transition-all duration-150 ${
                    selected
                      ? "bg-surface-hover border-white/25 shadow-sm"
                      : "bg-surface-raised border-line hover:border-line-strong hover:bg-surface-hover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <span className="font-mono text-[12px] text-ink truncate font-medium">
                      {lane.id}
                    </span>
                    <StatusPill tone={laneTone(lane.status)} dot={lane.status === "running"}>
                      {lane.status}
                    </StatusPill>
                  </div>
                  {multiTarget && lane.target ? (
                    <div className="font-mono text-[11px] text-signal truncate mb-2">
                      {shortHost(lane.target)}
                    </div>
                  ) : null}
                  <div className="flex justify-between text-[11.5px] text-ink-dim py-0.5">
                    <span>Duration</span>
                    <span className="font-mono text-ink tabular-nums">
                      {duration != null ? formatDuration(duration) : "—:—"}
                    </span>
                  </div>
                  <div className="flex justify-between text-[11.5px] text-ink-dim py-0.5">
                    <span>Facts emitted</span>
                    <span className="font-mono text-ink tabular-nums">{lane.facts}</span>
                  </div>
                  {lane.status === "running" ? (
                    <div className="mt-3 h-[2px] rounded-full bg-line overflow-hidden">
                      <div className="h-full w-1/3 bg-signal animate-[pulse_1.2s_ease-in-out_infinite] rounded-full" />
                    </div>
                  ) : null}
                </button>
              );
            })}
          </div>
        )}
      </Panel>

      <Panel
        title={
          <span className="inline-flex items-center gap-2">
            {panelView === "graph" ? (
              <BarChartIcon className="w-4 h-4 text-ink-dim" />
            ) : (
              <TerminalIcon className="w-4 h-4 text-ink-dim" />
            )}
            <span>
              {panelView === "graph" ? "Severity ranking by cyber tool" : "Live raw stream"}
            </span>
            {panelView === "stream" ? (
              <span className="font-mono text-[12px] font-normal text-ink-dim">{streamLabel}</span>
            ) : null}
            {anyRunning ? (
              <span className="w-1.5 h-1.5 rounded-full bg-signal animate-pulse" />
            ) : null}
          </span>
        }
        subtitle={
          panelView === "graph"
            ? "Ranked left to right by weighted severity score (Crit 4× · High 3× · Med 2× · Low 1× · Info 0.5×)"
            : `stdout / stderr · ${streamLabel} @ ${target ?? "no target"}`
        }
        action={
          <div className="flex flex-wrap items-center gap-2">
            {panelView === "graph" && selectedTarget ? (
              <div className="inline-flex rounded-xl bg-bg p-1 border border-line">
                <button
                  onClick={() => setGraphScope("all")}
                  className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-all duration-150 ${
                    effectiveScope === "all"
                      ? "bg-surface-raised text-ink shadow-sm border border-line"
                      : "text-ink-dim hover:text-ink border border-transparent"
                  }`}
                >
                  All targets
                </button>
                <button
                  onClick={() => setGraphScope("target")}
                  className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-all duration-150 max-w-[140px] truncate ${
                    effectiveScope === "target"
                      ? "bg-surface-raised text-ink shadow-sm border border-line"
                      : "text-ink-dim hover:text-ink border border-transparent"
                  }`}
                  title={selectedTarget}
                >
                  {shortHost(selectedTarget)}
                </button>
              </div>
            ) : null}
            <div className="inline-flex rounded-xl bg-bg p-1 border border-line">
              <button
                onClick={() => setPanelView("graph")}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-all duration-150 ${
                  panelView === "graph"
                    ? "bg-surface-raised text-ink shadow-sm border border-line"
                    : "text-ink-dim hover:text-ink border border-transparent"
                }`}
              >
                <BarChartIcon className="w-3.5 h-3.5" />
                Severity graph
              </button>
              <button
                onClick={() => setPanelView("stream")}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11.5px] font-medium transition-all duration-150 ${
                  panelView === "stream"
                    ? "bg-surface-raised text-ink shadow-sm border border-line"
                    : "text-ink-dim hover:text-ink border border-transparent"
                }`}
              >
                <TerminalIcon className="w-3.5 h-3.5" />
                Raw stream
                <span className="font-mono text-[10.5px] text-ink-faint tabular-nums">
                  {logLines.length}
                </span>
              </button>
            </div>
          </div>
        }
      >
        {panelView === "graph" ? (
          <div className="flex flex-col gap-5">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-[12px]">
              {SEVERITY_ORDER.map((sev) => {
                const meta = SEVERITY_META[sev];
                return (
                  <div key={sev} className="inline-flex items-center gap-2">
                    <span
                      className="w-2.5 h-2.5 rounded-[3px] shrink-0"
                      style={{ background: meta.barColor }}
                    />
                    <span className="text-ink-dim">{meta.label}</span>
                    <span className="font-mono text-ink font-medium tabular-nums">
                      {totals[sev]}
                    </span>
                    <span className="font-mono text-[11px] text-ink-faint">{meta.weight}×</span>
                  </div>
                );
              })}
              <span className="ml-auto font-mono text-[11.5px] text-ink-faint tabular-nums">
                {scopedIncidents.length} open finding{scopedIncidents.length === 1 ? "" : "s"} ·{" "}
                {bars.length} tool{bars.length === 1 ? "" : "s"}
              </span>
            </div>

            {bars.length === 0 ? (
              <EmptyState>
                No open findings or active tool runs yet. Bars populate automatically as cyber tools
                run and emit severity-rated findings.
              </EmptyState>
            ) : (
              <>
                <div className="overflow-x-auto pb-1">
                  <div className="relative min-w-[420px] pt-7 pb-1 pl-10 pr-2">
                    <div className="relative h-[220px]">
                      {/* Horizontal gridlines at 100%, 50%, 0% */}
                      <div className="absolute inset-x-0 top-0 border-t border-dashed border-line flex items-center">
                        <span className="absolute -left-10 -translate-y-1/2 font-mono text-[10.5px] text-ink-faint tabular-nums w-8 text-right">
                          {formatScore(maxScore)}
                        </span>
                      </div>
                      <div className="absolute inset-x-0 top-1/2 border-t border-dashed border-line flex items-center">
                        <span className="absolute -left-10 -translate-y-1/2 font-mono text-[10.5px] text-ink-faint tabular-nums w-8 text-right">
                          {formatScore(midScore)}
                        </span>
                      </div>
                      <div className="absolute inset-x-0 bottom-0 border-t border-line-strong flex items-center">
                        <span className="absolute -left-10 -translate-y-1/2 font-mono text-[10.5px] text-ink-faint tabular-nums w-8 text-right">
                          0
                        </span>
                      </div>

                      {/* Bars */}
                      <div className="relative z-10 h-full flex items-end gap-4 sm:gap-6 px-2">
                        {bars.map((bar, idx) => {
                          const totalHeightPct =
                            bar.score > 0 ? Math.max(8, (bar.score / maxScore) * 100) : 0;
                          const isSelected = selectedToolId === bar.toolId;
                          const isHighlighted = highlightedToolIds.has(bar.toolId);
                          const isRunning = bar.status === "running";
                          const tooltipText = [
                            `#${idx + 1} ${bar.toolId}`,
                            `Score: ${formatScore(bar.score)} pts`,
                            `Findings: ${bar.totalFindings}`,
                            ...SEVERITY_ORDER.filter((s) => bar.counts[s] > 0).map(
                              (s) => `${SEVERITY_META[s].label}: ${bar.counts[s]}`,
                            ),
                            bar.status !== "idle" ? `Status: ${bar.status}` : null,
                          ]
                            .filter(Boolean)
                            .join("\n");

                          return (
                            <button
                              key={bar.toolId}
                              type="button"
                              title={tooltipText}
                              onClick={() => setSelectedToolId(isSelected ? null : bar.toolId)}
                              className={`group flex-1 min-w-[72px] max-w-[140px] h-full flex flex-col justify-end items-center focus-visible:outline-none`}
                            >
                              <div className="mb-1.5 font-mono text-[11px] tabular-nums whitespace-nowrap">
                                {bar.score > 0 ? (
                                  <>
                                    <span className="text-ink font-medium">
                                      {formatScore(bar.score)}
                                    </span>
                                    <span className="text-ink-faint"> · {bar.totalFindings}</span>
                                  </>
                                ) : isRunning ? (
                                  <span className="text-signal animate-pulse">live</span>
                                ) : (
                                  <span className="text-ink-faint">0</span>
                                )}
                              </div>

                              <div
                                className={`w-full max-w-[58px] flex flex-col justify-end overflow-hidden rounded-t-lg transition-all duration-500 ease-out ${
                                  isSelected
                                    ? "ring-2 ring-white/50 ring-offset-2 ring-offset-surface"
                                    : isHighlighted
                                      ? "ring-1 ring-signal"
                                      : "group-hover:brightness-110"
                                }`}
                                style={{
                                  height: bar.score > 0 ? `${totalHeightPct}%` : isRunning ? "6px" : "2px",
                                  background:
                                    bar.score > 0
                                      ? "transparent"
                                      : isRunning
                                        ? "var(--color-signal)"
                                        : "var(--color-line-strong)",
                                }}
                              >
                                {bar.score > 0
                                  ? SEVERITY_ORDER.map((sev) => {
                                      const count = bar.counts[sev];
                                      if (count === 0) return null;
                                      const segPts = count * SEVERITY_META[sev].weight;
                                      const segPct = (segPts / bar.score) * 100;
                                      return (
                                        <div
                                          key={sev}
                                          className={`w-full transition-all duration-500 ease-out ${
                                            isRunning ? "animate-pulse" : ""
                                          }`}
                                          style={{
                                            height: `${segPct}%`,
                                            background: SEVERITY_META[sev].barColor,
                                          }}
                                        />
                                      );
                                    })
                                  : null}
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* X-axis tool labels + live status indicators */}
                    <div className="flex items-start gap-4 sm:gap-6 px-2 pt-3">
                      {bars.map((bar, idx) => {
                        const isSelected = selectedToolId === bar.toolId;
                        const dotClass =
                          bar.status === "running"
                            ? "bg-signal animate-pulse"
                            : bar.status === "completed"
                              ? "bg-verify"
                              : bar.status === "error" || bar.status === "timeout"
                                ? "bg-critical"
                                : "bg-transparent border border-line-strong";
                        return (
                          <button
                            key={bar.toolId}
                            type="button"
                            onClick={() => setSelectedToolId(isSelected ? null : bar.toolId)}
                            className="flex-1 min-w-[72px] max-w-[140px] flex flex-col items-center gap-1 text-center"
                          >
                            <span
                              className={`inline-flex items-center gap-1.5 font-mono text-[11px] max-w-full ${
                                isSelected ? "text-ink font-medium" : "text-ink-dim hover:text-ink"
                              }`}
                              title={bar.toolId}
                            >
                              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotClass}`} />
                              <span className="truncate">{bar.toolId}</span>
                            </span>
                            <span className="font-mono text-[10px] text-ink-faint tabular-nums">
                              #{idx + 1}
                              {bar.durationMs != null ? ` · ${formatDuration(bar.durationMs)}` : ""}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>

                {selectedTool ? (
                  <div className="rounded-xl border border-line bg-bg/60 overflow-hidden">
                    <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="font-mono text-[12.5px] font-medium text-ink truncate">
                          {selectedTool.toolId}
                        </span>
                        <StatusPill
                          tone={
                            selectedTool.status === "idle"
                              ? "muted"
                              : laneTone(selectedTool.status)
                          }
                          dot={selectedTool.status === "running"}
                        >
                          {selectedTool.status}
                        </StatusPill>
                        <span className="font-mono text-[11.5px] text-ink-faint tabular-nums">
                          {formatScore(selectedTool.score)} pts · {selectedTool.totalFindings}{" "}
                          finding{selectedTool.totalFindings === 1 ? "" : "s"}
                        </span>
                      </div>
                      <button
                        onClick={() => setSelectedToolId(null)}
                        className="text-[11.5px] font-mono text-ink-dim hover:text-ink transition-colors"
                      >
                        Clear
                      </button>
                    </div>
                    {selectedTool.incidents.length === 0 ? (
                      <p className="px-4 py-4 text-[12.5px] text-ink-dim">
                        No open findings attributed to{" "}
                        <span className="font-mono text-ink">{selectedTool.toolId}</span> in this
                        scope yet.
                      </p>
                    ) : (
                      <ul className="divide-y divide-line">
                        {selectedTool.incidents.map((inc) => (
                          <li
                            key={inc.incident_id}
                            className="px-4 py-3 flex items-center gap-3 text-[12.5px]"
                          >
                            <SeverityBar severity={inc.severity} />
                            <div className="min-w-0 flex-1">
                              <div className="text-ink font-medium truncate">{inc.title}</div>
                              <div className="font-mono text-[11px] text-ink-faint truncate mt-0.5">
                                {inc.target} · {inc.vuln_class}
                              </div>
                            </div>
                            <StatusPill tone={SEVERITY_META[inc.severity].pillTone}>
                              {inc.severity}
                            </StatusPill>
                            <span className="font-mono text-[11px] text-ink-faint tabular-nums shrink-0">
                              {inc.occurrence_count}×
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ) : (
                  <p className="text-[12px] text-ink-faint">
                    Click any bar to inspect the open findings reported by that tool.
                  </p>
                )}
              </>
            )}
          </div>
        ) : (
          <div
            ref={scrollRef}
            className="bg-bg border border-line rounded-xl p-4 h-[260px] overflow-y-auto font-mono text-[12px] leading-[1.65]"
          >
            {logLines.length === 0 ? (
              <p className="text-ink-faint">Awaiting tool output…</p>
            ) : (
              logLines.map((ev, i) => (
                <div key={i} className="whitespace-pre-wrap break-words">
                  <span className="text-ink-faint tabular-nums">
                    {new Date(ev.ts * 1000).toLocaleTimeString()}
                  </span>{" "}
                  {ev.kind === "tool_stdout" ? (
                    <span className="text-ink-faint">[{ev.tool_id}]</span>
                  ) : null}{" "}
                  <span style={{ color: logTone(ev.text) }}>{ev.text || <>&nbsp;</>}</span>
                </div>
              ))
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
