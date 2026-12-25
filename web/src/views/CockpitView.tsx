import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type {
  ArsenalToolItem,
  HuntStatus,
  ProbeRunRecord,
  ProbeStatus,
  ToolEvent,
  WsEvent,
} from "../lib/types";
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
  huntStatus,
  arsenalItems,
  externalError,
  onPassActiveChange,
  onHuntChange,
  onFireArsenalItem,
  onResetBreaker,
  onOpenTools,
  lastEvent,
  liveToolEvents,
  onClearToolEvents,
}: {
  passActive?: boolean;
  huntStatus: HuntStatus | null;
  arsenalItems: ArsenalToolItem[];
  externalError?: string | null;
  onPassActiveChange: (active: boolean) => void;
  onHuntChange: (next: HuntStatus) => void;
  onFireArsenalItem: (itemId: string, target?: string) => void;
  onResetBreaker: () => void;
  onOpenTools: () => void;
  lastEvent: WsEvent | null;
  liveToolEvents: ToolEvent[];
  onClearToolEvents: () => void;
}) {
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [runs, setRuns] = useState<ProbeRunRecord[]>([]);
  const [target, setTarget] = useState("");
  const [selectedItem, setSelectedItem] = useState<string>("");
  const [intervalS, setIntervalS] = useState<number>(15);
  const [running, setRunning] = useState(false);
  const [huntBusy, setHuntBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(0);

  const isHunting = Boolean(huntStatus?.active);
  const busy = Boolean(running || passActive || isHunting);

  const refresh = () => {
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
    api.probeRuns(30).then((r) => setRuns((r as ProbeRunRecord[]).slice().reverse())).catch(() => {});
  };

  useEffect(refresh, []);
  useEffect(() => {
    if (lastEvent?.type === "probe_run") refresh();
  }, [lastEvent]);

  useEffect(() => {
    if (!isHunting) return;
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [isHunting]);

  const countdownS =
    huntStatus?.next_pass_at && nowMs > 0
      ? Math.max(0, Math.ceil(huntStatus.next_pass_at - nowMs / 1000))
      : null;

  async function runPass() {
    onClearToolEvents();
    setRunning(true);
    onPassActiveChange(true);
    setError(null);
    try {
      const outcome = (await api.probeOnce(target || undefined, selectedItem || undefined)) as {
        killed?: boolean;
        error?: string | null;
      };
      if (outcome?.killed) setError("Pass stopped via kill switch.");
      refresh();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Probe pass failed.");
    } finally {
      setRunning(false);
      onPassActiveChange(false);
    }
  }

  async function startHunt() {
    onClearToolEvents();
    setHuntBusy(true);
    setError(null);
    try {
      const next = (await api.huntStart({
        target: target || undefined,
        item: selectedItem || undefined,
        interval_s: intervalS,
      })) as HuntStatus;
      onHuntChange(next);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to start continuous hunt.");
    } finally {
      setHuntBusy(false);
    }
  }

  async function stopHunt() {
    setHuntBusy(true);
    setError(null);
    try {
      const res = (await api.huntStop()) as { status: HuntStatus };
      if (res?.status) onHuntChange(res.status);
      refresh();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to stop continuous hunt.");
    } finally {
      setHuntBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <ToolCoordinator events={liveToolEvents} target={target || huntStatus?.target || status?.last_target} />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Panel>
          <div className="text-ink-dim text-[11.5px] mb-1">Circuit breaker</div>
          <div className="flex items-center gap-2">
            <StatusPill tone={status?.circuit_open ? "critical" : "verify"}>
              {status?.circuit_open ? "open" : "closed"}
            </StatusPill>
            {status?.circuit_open ? (
              <button
                onClick={onResetBreaker}
                className="font-mono text-[11px] text-signal hover:underline"
              >
                reset
              </button>
            ) : null}
          </div>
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

      <Panel
        title="Offensive mission control · continuous white-hat hunt"
        action={
          <StatusPill tone={isHunting ? "signal" : huntStatus?.state === "paused" ? "critical" : "muted"}>
            {isHunting ? `active · ${huntStatus?.state.replace("_", " ")}` : huntStatus?.state ?? "idle"}
          </StatusPill>
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-[1fr_240px_110px] gap-2 mb-3">
          <TextInput
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://target (defaults to scope.json)"
            disabled={isHunting}
          />
          <select
            value={selectedItem}
            onChange={(e) => setSelectedItem(e.target.value)}
            disabled={isHunting}
            className="rounded-sm border border-line-strong bg-bg px-2.5 py-1.5 text-[12px] font-mono text-ink focus:border-signal-dim"
            aria-label="Arsenal selection"
          >
            <option value="">Auto-rotate all matching arsenal</option>
            {arsenalItems.map((item) => (
              <option key={item.id} value={item.id}>
                {item.id} ({item.kind})
              </option>
            ))}
          </select>
          <select
            value={intervalS}
            onChange={(e) => setIntervalS(Number(e.target.value))}
            disabled={isHunting}
            className="rounded-sm border border-line-strong bg-bg px-2.5 py-1.5 text-[12px] font-mono text-ink focus:border-signal-dim"
            aria-label="Hunt interval"
          >
            <option value={5}>every 5s</option>
            <option value={15}>every 15s</option>
            <option value={30}>every 30s</option>
            <option value={60}>every 60s</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isHunting ? (
            <Button variant="danger" onClick={stopHunt} disabled={huntBusy}>
              {huntBusy ? "Stopping…" : "Stop hunt"}
            </Button>
          ) : (
            <Button variant="primary" onClick={startHunt} disabled={busy || huntBusy}>
              {huntBusy ? "Starting…" : "Start continuous hunt"}
            </Button>
          )}
          <Button onClick={runPass} disabled={busy || huntBusy}>
            {running || passActive ? "Running…" : "Run 1 pass"}
          </Button>
          {isHunting ? (
            <span className="font-mono text-[11.5px] text-ink-dim ml-2">
              {huntStatus?.state === "running_pass"
                ? `Executing pass #${(huntStatus.passes_completed ?? 0) + 1} against ${huntStatus.target}`
                : huntStatus?.state === "waiting_interval" && countdownS !== null
                  ? `Next rotating pass in ${countdownS}s (${huntStatus.passes_completed} completed)`
                  : huntStatus?.state === "cooling_down" && countdownS !== null
                    ? `Circuit breaker cooling down — recovery probe in ${countdownS}s`
                    : huntStatus?.state}
              {huntStatus?.last_angle ? ` · last angle: ${huntStatus.last_angle}` : ""}
            </span>
          ) : null}
        </div>

        {status?.circuit_open ? (
          <div className="mt-3 border border-critical-dim/60 bg-critical/5 rounded-sm px-3 py-2 flex items-center justify-between gap-3">
            <span className="font-mono text-[11.5px] text-critical">
              Circuit breaker OPEN: {status.circuit_reason ?? "target health threshold exceeded"}
            </span>
            <Button variant="primary" onClick={onResetBreaker}>
              Reset circuit breaker
            </Button>
          </div>
        ) : null}

        {huntStatus?.stop_reason && !isHunting ? (
          <p className="text-ink-dim font-mono text-[11.5px] mt-2">
            Last hunt stopped: {huntStatus.stop_reason}
          </p>
        ) : null}
        {error || externalError ? (
          <p className="text-critical text-[12px] mt-2 font-mono">{error || externalError}</p>
        ) : null}
        {status?.circuit_reason && !status?.circuit_open ? (
          <KeyValue label="Circuit reason" value={status.circuit_reason} />
        ) : null}
      </Panel>

      <Panel
        title={`Arsenal rotation & quick-fire · ${arsenalItems.length}`}
        action={
          <button
            onClick={onOpenTools}
            className="text-[11.5px] font-mono text-signal hover:underline"
          >
            View all 8 tools &amp; arsenal →
          </button>
        }
      >
        {arsenalItems.length === 0 ? (
          <EmptyState>No arsenal items loaded.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {arsenalItems.map((item) => {
              const isLast = status?.last_item_id === item.id;
              return (
                <div
                  key={item.id}
                  className={`border rounded-sm p-3 bg-surface-raised flex flex-col gap-1.5 ${
                    isLast ? "border-signal-dim" : "border-line"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] text-ink truncate">{item.id}</span>
                    <StatusPill tone={isLast ? "signal" : "muted"}>
                      {isLast ? "last run" : item.kind}
                    </StatusPill>
                  </div>
                  <p className="text-[11.5px] text-ink-dim line-clamp-2 flex-1">{item.description}</p>
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="font-mono text-[10.5px] text-ink-faint truncate">
                      {item.target_types.join(", ")}
                    </span>
                    <button
                      disabled={busy}
                      onClick={() => onFireArsenalItem(item.id, target || undefined)}
                      className="font-mono text-[11px] px-2 py-0.5 rounded-sm border border-signal-dim text-signal hover:bg-signal/10 disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      Fire
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      <Panel title="Pass history">
        {runs.length === 0 ? (
          <EmptyState>No probe passes recorded yet. Run one above.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {runs.map((r, i) => {
              const itemLabel = r.actual_item || r.item || r.outcome?.result?.item_id || null;
              const angleLabel = r.angle || r.outcome?.angle?.angle_name || null;
              return (
                <li key={i} className="flex items-center gap-3 py-2 text-[12.5px]">
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ background: r.outcome.ok ? "var(--color-verify)" : "var(--color-critical)" }}
                  />
                  <span className="font-mono text-ink-dim w-20 shrink-0">{timeAgo(r.ts)}</span>
                  <span className="font-mono text-ink truncate flex-1">
                    {r.target ?? "scope default"}
                    {itemLabel ? <span className="text-signal"> · {itemLabel}</span> : null}
                    {angleLabel ? <span className="text-ink-faint"> · {angleLabel}</span> : null}
                  </span>
                  <span className="text-ink-dim shrink-0 max-w-[260px] truncate">
                    {r.outcome.ok ? "ok" : r.outcome.error ?? "failed"}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </div>
  );
}
