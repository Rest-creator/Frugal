import { useEffect, useRef, useState } from "react";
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

export function RunBar({ passActive, refreshKey }: { passActive: boolean; refreshKey: number }) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const startRef = useRef<number | null>(null);

  useEffect(() => {
    api.getTarget().then((s) => setScope(s as ScopePolicy)).catch(() => {});
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
  }, [refreshKey]);

  useEffect(() => {
    if (!passActive) {
      startRef.current = null;
      return;
    }
    startRef.current = Date.now();
    setElapsedMs(0);
    const id = setInterval(() => {
      if (startRef.current) setElapsedMs(Date.now() - startRef.current);
    }, 1000);
    return () => clearInterval(id);
  }, [passActive]);

  const scopeConfigured = Boolean(
    scope && (scope.allowlisted_hosts.length || scope.allowlisted_cidrs.length || scope.allowlisted_urls.length),
  );
  const target = status?.last_target || scope?.allowlisted_hosts[0] || scope?.allowlisted_urls[0] || null;

  return (
    <div className="border-b border-line px-5 py-2 flex items-center gap-4 bg-surface/40">
      <span className="font-mono text-[12px] text-ink truncate max-w-[220px]">
        {target ?? "no target set"}
      </span>
      <StatusPill tone={scopeConfigured ? "verify" : "critical"}>
        {scopeConfigured ? "scope locked" : "scope empty"}
      </StatusPill>
      <StatusPill tone={status?.circuit_open ? "critical" : "muted"}>
        breaker {status?.circuit_open ? "open" : "closed"}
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
      </div>
    </div>
  );
}
