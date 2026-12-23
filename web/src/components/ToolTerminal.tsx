import { useEffect, useRef, useState } from "react";
import type { ToolEvent } from "../lib/types";
import { Panel, StatusPill } from "./ui";

type LaneStatus = "running" | "done" | "error" | "timeout";

interface Lane {
  id: string;
  status: LaneStatus;
  elapsedMs?: number;
  findings?: number;
}

function laneTone(status: LaneStatus): "signal" | "verify" | "critical" {
  if (status === "running") return "signal";
  if (status === "done") return "verify";
  return "critical";
}

export function ToolCoordinator({ events }: { events: ToolEvent[] }) {
  const [filter, setFilter] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const lanes = new Map<string, Lane>();
  for (const ev of events) {
    const id = ev.sub_item_id || ev.item_id;
    if (!id) continue;
    if (ev.kind === "tool_start") {
      lanes.set(id, { id, status: "running" });
    } else if (ev.kind === "tool_done") {
      lanes.set(id, {
        id,
        status: ev.timed_out ? "timeout" : ev.ok ? "done" : "error",
        elapsedMs: ev.elapsed_ms,
        findings: ev.findings,
      });
    }
  }

  const logLines = events.filter(
    (e) => e.kind === "log" && (!filter || e.text?.includes(filter) || e.item_id === filter),
  );

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [logLines.length]);

  return (
    <div className="flex flex-col gap-3">
      <Panel title="Tool lanes">
        {lanes.size === 0 ? (
          <p className="text-ink-faint text-[11.5px]">No tool activity yet — run a pass below.</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => setFilter(null)}
              className={`px-2.5 py-1 rounded-sm border text-[11.5px] font-mono ${
                filter === null ? "border-signal-dim text-signal" : "border-line-strong text-ink-dim"
              }`}
            >
              all tools
            </button>
            {[...lanes.values()].map((lane) => (
              <button
                key={lane.id}
                onClick={() => setFilter(lane.id === filter ? null : lane.id)}
                className={`flex items-center gap-2 px-2.5 py-1 rounded-sm border text-[11.5px] font-mono ${
                  filter === lane.id ? "border-ink-dim" : "border-line-strong"
                }`}
              >
                <StatusPill tone={laneTone(lane.status)}>{lane.status}</StatusPill>
                <span className="text-ink truncate max-w-[160px]">{lane.id}</span>
                {lane.elapsedMs != null ? (
                  <span className="text-ink-faint">{(lane.elapsedMs / 1000).toFixed(1)}s</span>
                ) : null}
                {lane.findings != null ? (
                  <span className="text-ink-faint">{lane.findings}f</span>
                ) : null}
              </button>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Live terminal">
        <div
          ref={scrollRef}
          className="bg-bg border border-line rounded-sm p-3 h-[200px] overflow-y-auto font-mono text-[11.5px] leading-relaxed"
        >
          {logLines.length === 0 ? (
            <p className="text-ink-faint">No output yet.</p>
          ) : (
            logLines.map((ev, i) => (
              <div key={i} className="text-ink-dim">
                <span className="text-ink-faint">{new Date(ev.ts * 1000).toLocaleTimeString()}</span>{" "}
                <span className="text-ink">{ev.text}</span>
              </div>
            ))
          )}
        </div>
      </Panel>
    </div>
  );
}
