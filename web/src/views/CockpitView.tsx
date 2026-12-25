import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { ProbeRunRecord, ProbeStatus, ToolEvent, WsEvent } from "../lib/types";
import { Button, EmptyState, KeyValue, Panel, StatusPill, TextInput } from "../components/ui";
import { ToolCoordinator } from "../components/ToolTerminal";

function timeAgo(ts: number) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  return `${Math.round(s / 3600)}h ago`;
}

export function CockpitView({
  passActive,
  externalError,
  onPassActiveChange,
  lastEvent,
  liveToolEvents,
  onClearToolEvents,
}: {
  passActive?: boolean;
  externalError?: string | null;
  onPassActiveChange: (active: boolean) => void;
  lastEvent: WsEvent | null;
  liveToolEvents: ToolEvent[];
  onClearToolEvents: () => void;
}) {
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [runs, setRuns] = useState<ProbeRunRecord[]>([]);
  const [target, setTarget] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => {
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
    api.probeRuns(30).then((r) => setRuns((r as ProbeRunRecord[]).slice().reverse())).catch(() => {});
  };

  useEffect(refresh, []);
  useEffect(() => {
    if (lastEvent?.type === "probe_run") refresh();
  }, [lastEvent]);

  async function runPass() {
    onClearToolEvents();
    setRunning(true);
    onPassActiveChange(true);
    setError(null);
    try {
      const outcome = (await api.probeOnce(target || undefined)) as { killed?: boolean; error?: string | null };
      if (outcome?.killed) setError("Pass stopped via kill switch.");
      refresh();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Probe pass failed.");
    } finally {
      setRunning(false);
      onPassActiveChange(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <ToolCoordinator events={liveToolEvents} target={target || status?.last_target} />
      <div className="grid grid-cols-4 gap-4">
        <Panel>
          <div className="text-ink-dim text-[11.5px] mb-1">Circuit breaker</div>
          <StatusPill tone={status?.circuit_open ? "critical" : "verify"}>
            {status?.circuit_open ? "open" : "closed"}
          </StatusPill>
        </Panel>
        <Panel>
          <div className="text-ink-dim text-[11.5px] mb-1">Passes run</div>
          <div className="font-mono text-xl text-ink">{status?.pass_count ?? "—"}</div>
        </Panel>
        <Panel>
          <div className="text-ink-dim text-[11.5px] mb-1">Last target</div>
          <div className="font-mono text-[12.5px] text-ink truncate">{status?.last_target ?? "—"}</div>
        </Panel>
        <Panel>
          <div className="text-ink-dim text-[11.5px] mb-1">Last pass</div>
          <div className="font-mono text-[12.5px] text-ink">{status?.last_pass_at ?? "—"}</div>
        </Panel>
      </div>

      <Panel title="Run a probe pass">
        <div className="flex gap-2 mb-2">
          <TextInput
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://target (defaults to scope.json)"
          />
          <Button variant="primary" onClick={runPass} disabled={running || passActive}>
            {running || passActive ? "Running…" : "Run pass"}
          </Button>
        </div>
        {error || externalError ? (
          <p className="text-critical text-[12px] mt-2">{error || externalError}</p>
        ) : null}
        {status?.circuit_reason ? (
          <KeyValue label="Circuit reason" value={status.circuit_reason} />
        ) : null}
      </Panel>

      <Panel title="Pass history">
        {runs.length === 0 ? (
          <EmptyState>No probe passes recorded yet. Run one above.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {runs.map((r, i) => (
              <li key={i} className="flex items-center gap-3 py-2 text-[12.5px]">
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{ background: r.outcome.ok ? "var(--color-verify)" : "var(--color-critical)" }}
                />
                <span className="font-mono text-ink-dim w-20 shrink-0">{timeAgo(r.ts)}</span>
                <span className="font-mono text-ink truncate flex-1">{r.target ?? "scope default"}</span>
                <span className="text-ink-dim">{r.outcome.ok ? "ok" : r.outcome.error ?? "failed"}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
