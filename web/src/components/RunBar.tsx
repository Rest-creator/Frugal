import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { ProbeStatus, ScopePolicy } from "../lib/types";
import { StatusPill } from "./ui";
import { SweepIndicator } from "./SweepIndicator";

function formatElapsed(ms: number) {
  const s = Math.floor(ms / 1000);
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function RunBar({
  passActive,
  passStartedAt,
  refreshKey,
}: {
  passActive: boolean;
  passStartedAt: number | null;
  refreshKey: number;
}) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [nowMs, setNowMs] = useState(0);
  const [copied, setCopied] = useState(false);
  const [killing, setKilling] = useState(false);

  useEffect(() => {
    api.getTarget().then((s) => setScope(s as ScopePolicy)).catch(() => {});
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
  }, [refreshKey]);

  useEffect(() => {
    if (!passActive || passStartedAt === null) return;
    const id = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, [passActive, passStartedAt]);

  const elapsedMs = passActive && passStartedAt !== null && nowMs >= passStartedAt ? nowMs - passStartedAt : 0;

  const scopeConfigured = Boolean(
    scope && (scope.allowlisted_hosts.length || scope.allowlisted_cidrs.length || scope.allowlisted_urls.length),
  );
  const target = status?.last_target || scope?.allowlisted_hosts[0] || scope?.allowlisted_urls[0] || null;

  function copyTarget() {
    if (!target) return;
    navigator.clipboard?.writeText(target).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    });
  }

  function killPass() {
    setKilling(true);
    api.probeKill().finally(() => setKilling(false));
  }

  return (
    <div className="border-b border-line px-5 py-2 flex items-center gap-4 bg-surface/40">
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
      <span className="text-ink-faint text-[11.5px] font-mono">
        {status?.pass_count ?? 0} passes run
      </span>
      <div className="ml-auto flex items-center gap-3">
        {passActive ? (
          <span className="font-mono text-[11.5px] text-signal">elapsed {formatElapsed(elapsedMs)}</span>
        ) : null}
        <span className="text-[11.5px] font-mono text-ink-dim">
          {passActive ? "pass in flight" : "idle"}
        </span>
        <SweepIndicator active={passActive} size={22} />
        <button
          onClick={killPass}
          disabled={!passActive || killing}
          title={passActive ? "Stop the in-flight pass and remove its sandbox containers" : "No pass in flight"}
          className={`px-2.5 py-1 rounded-sm border text-[11px] font-mono transition-colors ${
            passActive && !killing
              ? "border-critical-dim text-critical hover:bg-critical/10"
              : "border-critical-dim text-critical opacity-50 cursor-not-allowed"
          }`}
        >
          {killing ? "Killing…" : "Kill switch"}
        </button>
      </div>
    </div>
  );
}
