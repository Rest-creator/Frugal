import { useEffect, useRef, useState } from "react";
import type { ToolEvent } from "../lib/types";
import { TerminalIcon } from "./Icons";
import { Panel, StatusPill } from "./ui";

type LaneStatus = "running" | "completed" | "error" | "timeout" | "queued";

interface Lane {
  key: string;
  id: string;
  target?: string;
  status: LaneStatus;
  startTs?: number;
  elapsedMs?: number;
  facts: number;
}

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

function formatDuration(ms: number) {
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

function logTone(text: string | undefined) {
  if (!text) return "var(--color-ink-dim)";
  if (text.startsWith("✓")) return "var(--color-verify)";
  if (text.startsWith("✖")) return "var(--color-critical)";
  if (text.startsWith("⏱") || text.startsWith("📦")) return "var(--color-caution)";
  return "var(--color-ink-dim)";
}

export function ToolCoordinator({ events, target }: { events: ToolEvent[]; target?: string | null }) {
  const [filterKey, setFilterKey] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);

  const lanes = new Map<string, Lane>();
  const targetsSeen = new Set<string>();
  for (const ev of events) {
    const id = ev.sub_item_id || ev.item_id;
    if (!id) continue;
    const evTarget = ev.target ? String(ev.target) : undefined;
    if (evTarget) targetsSeen.add(shortHost(evTarget));
    const host = evTarget ? shortHost(evTarget) : "";
    const key = `${host}::${id}`;
    if (ev.kind === "tool_start") {
      lanes.set(key, { key, id, target: evTarget, status: "running", startTs: ev.ts, facts: 0 });
    } else if (ev.kind === "tool_done") {
      const prev = lanes.get(key);
      lanes.set(key, {
        key,
        id,
        target: evTarget ?? prev?.target,
        status: ev.timed_out ? "timeout" : ev.ok ? "completed" : "error",
        elapsedMs: ev.elapsed_ms,
        facts: prev?.facts ?? 0,
      });
    } else if (ev.kind === "fact_discovered" && ev.tool_id) {
      const factKey = `${host}::${ev.tool_id}`;
      const existing = lanes.get(factKey);
      if (existing) existing.facts += 1;
    }
  }
  const multiTarget = targetsSeen.size > 1;
  const activeLane = filterKey ? lanes.get(filterKey) ?? null : null;

  const anyRunning = [...lanes.values()].some((l) => l.status === "running");
  useEffect(() => {
    if (!anyRunning) return;
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [anyRunning]);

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
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [logLines.length]);

  const streamLabel = activeLane
    ? `${activeLane.id}${multiTarget && activeLane.target ? ` @ ${shortHost(activeLane.target)}` : ""}`
    : "all tools";

  return (
    <div className="flex flex-col gap-6">
      <Panel
        title="Active tool lanes"
        subtitle={lanes.size > 0 ? "Select a lane to filter terminal output" : undefined}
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
            No tool activity in this session yet — launch a hunt or run a pass below.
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
                  onClick={() => setFilterKey(selected ? null : lane.key)}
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
            <TerminalIcon className="w-4 h-4 text-ink-dim" />
            <span>Live terminal</span>
            <span className="font-mono text-[12px] font-normal text-ink-dim">
              {streamLabel}
            </span>
            {anyRunning ? (
              <span className="w-1.5 h-1.5 rounded-full bg-signal animate-pulse" />
            ) : null}
          </span>
        }
        action={
          <span className="text-ink-faint text-[11.5px] font-mono tabular-nums">
            {logLines.length} line{logLines.length === 1 ? "" : "s"}
          </span>
        }
        bodyClassName="p-4 sm:p-5"
      >
        <div className="flex items-center justify-between text-ink-faint text-[11px] font-mono mb-2.5 px-1">
          <span className="truncate">
            stdout / stderr · {streamLabel} @ {target ?? "no target"}
          </span>
        </div>
        <div
          ref={scrollRef}
          className="bg-bg border border-line rounded-xl p-4 h-[240px] overflow-y-auto font-mono text-[12px] leading-[1.65]"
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
      </Panel>
    </div>
  );
}
