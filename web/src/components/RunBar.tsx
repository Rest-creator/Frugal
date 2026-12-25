import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { HuntStatus, ProbeStatus, ScopePolicy } from "../lib/types";
import { StatusPill } from "./ui";
import { SweepIndicator } from "./SweepIndicator";

function formatElapsed(ms: number) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function RunBar({
  passActive,
  passStartedAt,
  huntStatus,
  refreshKey,
  onResetBreaker,
  onStopHunt,
}: {
  passActive: boolean;
  passStartedAt: number | null;
  huntStatus: HuntStatus | null;
  refreshKey: number;
  onResetBreaker: () => void;
  onStopHunt: () => void;
}) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [nowMs, setNowMs] = useState(0);
  const [copied, setCopied] = useState(false);
  const [killing, setKilling] = useState(false);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    api.getTarget().then((s) => setScope(s as ScopePolicy)).catch(() => {});
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
  }, [refreshKey]);

  const isHunting = Boolean(huntStatus?.active);
  const activeCount = huntStatus?.active_count ?? (isHunting ? 1 : 0);
  const active = passActive || isHunting;

  useEffect(() => {
    if (!active) return;
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [active]);

  const elapsedMs = passActive && passStartedAt !== null && nowMs >= passStartedAt ? nowMs - passStartedAt : 0;
  const nextCountdownS =
    huntStatus?.next_pass_at && nowMs > 0
      ? Math.max(0, Math.ceil(huntStatus.next_pass_at - nowMs / 1000))
      : null;

  const scopeConfigured = Boolean(
    scope && (scope.allowlisted_hosts.length || scope.allowlisted_cidrs.length || scope.allowlisted_urls.length),
  );
  const target =
    huntStatus?.target ||
    status?.last_target ||
    scope?.allowlisted_hosts[0] ||
    scope?.allowlisted_urls[0] ||
    null;

  function copyTarget() {
    if (!target) return;
    navigator.clipboard?.writeText(target).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    });
  }

  function killPass() {
    setKilling(true);
    const action = isHunting ? Promise.resolve(onStopHunt()) : api.probeKill();
    action.finally(() => setKilling(false));
  }

  function handleReset() {
    setResetting(true);
    Promise.resolve(onResetBreaker()).finally(() => setResetting(false));
  }

  return (
    <div className="border-b border-line px-5 py-2 flex flex-wrap items-center gap-3 bg-surface/40">
      <button
        onClick={copyTarget}
        disabled={!target}
        className="flex items-center gap-1.5 font-mono text-[12px] text-ink truncate max-w-[240px] disabled:cursor-default"
        title={target ? "Copy target" : undefined}
      >
        {target ?? "no target set"}
        {target ? (
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" className="shrink-0 text-ink-faint">
            <rect x="9" y="9" width="12" height="12" rx="1.5" stroke="currentColor" strokeWidth="2" />
            <path d="M5 15V5a2 2 0 0 1 2-2h10" stroke="currentColor" strokeWidth="2" />
          </svg>
        ) : null}
        {copied ? <span className="text-verify">copied</span> : null}
      </button>
      <StatusPill tone={scopeConfigured ? "verify" : "critical"}>
        <svg width="10" height="10" viewBox="0 0 24 24" fill="none" className="shrink-0">
          <rect x="5" y="11" width="14" height="10" rx="1.5" stroke="currentColor" strokeWidth="2" />
          <path d="M8 11V7a4 4 0 0 1 8 0v4" stroke="currentColor" strokeWidth="2" />
        </svg>
        {scopeConfigured ? "scope locked" : "scope empty"}
      </StatusPill>
      <StatusPill tone={status?.circuit_open ? "critical" : "muted"}>
        circuit breaker: {status?.circuit_open ? "tripped" : "nominal"}
      </StatusPill>
      {status?.circuit_open ? (
        <button
          onClick={handleReset}
          disabled={resetting}
          className="px-2 py-0.5 rounded-sm border border-signal-dim text-signal hover:bg-signal/10 text-[11px] font-mono transition-colors disabled:opacity-50"
        >
          {resetting ? "Resetting…" : "Reset breaker"}
        </button>
      ) : null}
      {isHunting ? (
        <StatusPill tone="signal">
          {activeCount > 1
            ? `HUNTING · ${activeCount} systems · ${huntStatus?.passes_completed ?? 0} passes`
            : `HUNTING · pass #${(huntStatus?.passes_completed ?? 0) + (huntStatus?.state === "running_pass" ? 1 : 0)}${
                huntStatus?.state === "waiting_interval" && nextCountdownS !== null
                  ? ` · next ${nextCountdownS}s`
                  : huntStatus?.state === "cooling_down" && nextCountdownS !== null
                    ? ` · cooldown ${nextCountdownS}s`
                    : ""
              }`}
        </StatusPill>
      ) : null}
      <span className="text-ink-faint text-[11.5px] font-mono">
        {status?.pass_count ?? 0} passes run
      </span>
      <div className="ml-auto flex items-center gap-3">
        {passActive && !isHunting ? (
          <span className="font-mono text-[11.5px] text-signal">elapsed {formatElapsed(elapsedMs)}</span>
        ) : null}
        <span className="text-[11.5px] font-mono text-ink-dim">
          {isHunting ? huntStatus?.state.replace("_", " ") : passActive ? "pass in flight" : "idle"}
        </span>
        <SweepIndicator active={active} size={22} />
        <button
          onClick={killPass}
          disabled={!active || killing}
          title={active ? "Stop the active hunt/pass and remove its sandbox containers" : "No pass in flight"}
          className={`px-2.5 py-1 rounded-sm border text-[11px] font-mono transition-colors ${
            active && !killing
              ? "border-critical-dim text-critical hover:bg-critical/10"
              : "border-critical-dim text-critical opacity-50 cursor-not-allowed"
          }`}
        >
          {killing ? "Stopping…" : "Kill switch"}
        </button>
      </div>
    </div>
  );
}
