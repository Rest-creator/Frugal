import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { HuntStatus, ProbeStatus, ScopePolicy } from "../lib/types";
import { CheckIcon, CopyIcon, LockIcon, MenuIcon } from "./Icons";
import { Button, StatusPill } from "./ui";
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
  onOpenMobileNav,
}: {
  passActive: boolean;
  passStartedAt: number | null;
  huntStatus: HuntStatus | null;
  refreshKey: number;
  onResetBreaker: () => void;
  onStopHunt: () => void;
  onOpenMobileNav?: () => void;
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
    scope &&
      (scope.allowlisted_hosts.length ||
        scope.allowlisted_cidrs.length ||
        scope.allowlisted_urls.length ||
        scope.allowlisted_paths?.length),
  );
  const target =
    huntStatus?.target ||
    status?.last_target ||
    scope?.allowlisted_hosts[0] ||
    scope?.allowlisted_urls[0] ||
    scope?.allowlisted_paths?.[0] ||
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
    <header className="sticky top-0 z-20 bg-bg/85 backdrop-blur-md border-b border-line px-5 sm:px-8 py-3 flex flex-wrap items-center gap-x-3 gap-y-2">
      {onOpenMobileNav ? (
        <button
          onClick={onOpenMobileNav}
          className="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-lg border border-line bg-surface text-ink-dim hover:text-ink transition-colors"
          aria-label="Open navigation"
        >
          <MenuIcon className="w-4 h-4" />
        </button>
      ) : null}

      <button
        onClick={copyTarget}
        disabled={!target}
        className="flex items-center gap-2 font-mono text-[12px] text-ink hover:text-white transition-colors truncate max-w-[260px] disabled:cursor-default"
        title={target ? "Copy active target" : undefined}
      >
        <span className="truncate">{target ?? "No target set"}</span>
        {target ? (
          copied ? (
            <CheckIcon className="w-3.5 h-3.5 text-verify shrink-0" />
          ) : (
            <CopyIcon className="w-3.5 h-3.5 text-ink-faint shrink-0" />
          )
        ) : null}
      </button>

      <div className="hidden sm:block w-px h-4 bg-line" />

      <StatusPill tone={scopeConfigured ? "verify" : "critical"}>
        <LockIcon className="w-3 h-3 shrink-0" />
        {scopeConfigured ? "scope locked" : "scope empty"}
      </StatusPill>

      <StatusPill tone={status?.circuit_open ? "critical" : "muted"} dot>
        breaker {status?.circuit_open ? "tripped" : "nominal"}
      </StatusPill>

      {status?.circuit_open ? (
        <Button size="sm" variant="default" onClick={handleReset} disabled={resetting}>
          {resetting ? "Resetting…" : "Reset breaker"}
        </Button>
      ) : null}

      {isHunting ? (
        <StatusPill tone="signal" dot>
          {activeCount > 1
            ? `${activeCount} systems · ${huntStatus?.passes_completed ?? 0} passes`
            : `pass #${(huntStatus?.passes_completed ?? 0) + (huntStatus?.state === "running_pass" ? 1 : 0)}${
                huntStatus?.state === "waiting_interval" && nextCountdownS !== null
                  ? ` · next ${nextCountdownS}s`
                  : huntStatus?.state === "cooling_down" && nextCountdownS !== null
                    ? ` · cooldown ${nextCountdownS}s`
                    : ""
              }`}
        </StatusPill>
      ) : null}

      <span className="hidden md:inline text-ink-faint text-[11.5px] font-mono tabular-nums">
        {status?.pass_count ?? 0} passes
      </span>

      <div className="ml-auto flex items-center gap-3">
        {passActive && !isHunting ? (
          <span className="font-mono text-[11.5px] text-signal tabular-nums">
            {formatElapsed(elapsedMs)}
          </span>
        ) : null}
        <span className="hidden sm:inline text-[11.5px] font-mono text-ink-dim">
          {isHunting ? huntStatus?.state.replace("_", " ") : passActive ? "running" : "idle"}
        </span>
        <SweepIndicator active={active} size={22} />
        <Button
          size="sm"
          variant="danger"
          onClick={killPass}
          disabled={!active || killing}
          title={active ? "Stop the active hunt/pass and remove its sandbox containers" : "No pass in flight"}
        >
          {killing ? "Stopping…" : "Kill switch"}
        </Button>
      </div>
    </header>
  );
}
