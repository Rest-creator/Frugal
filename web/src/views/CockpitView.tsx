import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import type {
  ArsenalToolItem,
  HuntStatus,
  Incident,
  ProbeRunRecord,
  ProbeStatus,
  ScopePolicy,
  TargetHuntRecord,
  ToolEvent,
  WsEvent,
} from "../lib/types";
import { AlertIcon, ArrowUpRightIcon } from "../components/Icons";
import {
  Button,
  EmptyState,
  KeyValue,
  Panel,
  SelectInput,
  StatusPill,
  TextInput,
} from "../components/ui";
import { ToolCoordinator } from "../components/ToolTerminal";

const ALL_VALUE = "__all__";
const CUSTOM_VALUE = "__custom__";

function timeAgo(ts: number, nowMs: number) {
  if (nowMs <= 0) return "recent";
  const s = Math.max(0, Math.round(nowMs / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  return `${Math.round(s / 3600)}h ago`;
}

function normalizeAuthorizedTargets(policy: ScopePolicy | null): string[] {
  if (!policy) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (raw: string) => {
    const clean = raw.trim().replace(/\/+$/, "");
    if (!clean) return;
    const norm = clean.includes("://") ? clean : `https://${clean.toLowerCase()}`;
    if (!seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  };
  for (const h of policy.allowlisted_hosts ?? []) push(h);
  for (const u of policy.allowlisted_urls ?? []) push(u);
  return out;
}

function huntTone(rec: TargetHuntRecord): "signal" | "verify" | "critical" | "muted" {
  if (rec.circuit_open || rec.state === "paused") return "critical";
  if (rec.active) return "signal";
  if (rec.passes_completed > 0) return "verify";
  return "muted";
}

export function CockpitView({
  passActive,
  huntStatus,
  scopeRefreshKey,
  totalTools,
  arsenalItems,
  externalError,
  onPassActiveChange,
  onHuntChange,
  onFireArsenalItem,
  onResetBreaker,
  onStopHunt,
  onOpenTools,
  lastEvent,
  liveToolEvents,
  onClearToolEvents,
}: {
  passActive?: boolean;
  huntStatus: HuntStatus | null;
  scopeRefreshKey: number;
  totalTools: number;
  arsenalItems: ArsenalToolItem[];
  externalError?: string | null;
  onPassActiveChange: (active: boolean) => void;
  onHuntChange: (next: HuntStatus) => void;
  onFireArsenalItem: (itemId: string, target?: string) => void;
  onResetBreaker: (target?: string) => void;
  onStopHunt: (target?: string) => void;
  onOpenTools: () => void;
  lastEvent: WsEvent | null;
  liveToolEvents: ToolEvent[];
  onClearToolEvents: () => void;
}) {
  const [status, setStatus] = useState<ProbeStatus | null>(null);
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [runs, setRuns] = useState<ProbeRunRecord[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selection, setSelection] = useState<string>("");
  const [customTarget, setCustomTarget] = useState("");
  const [selectedItem, setSelectedItem] = useState<string>("");
  const [intervalS, setIntervalS] = useState<number>(15);
  const [running, setRunning] = useState(false);
  const [huntBusy, setHuntBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(0);

  const authorizedTargets = useMemo(() => normalizeAuthorizedTargets(scope), [scope]);
  const authorizedPaths = useMemo(() => scope?.allowlisted_paths ?? [], [scope]);
  const effectiveSelection =
    selection ||
    (authorizedTargets.length > 0
      ? authorizedTargets[0]
      : authorizedPaths.length > 0
        ? authorizedPaths[0]
        : CUSTOM_VALUE);
  const isAllSelected = effectiveSelection === ALL_VALUE;
  const isCustomSelected = effectiveSelection === CUSTOM_VALUE;
  const singleTarget = isCustomSelected
    ? customTarget.trim()
    : isAllSelected
      ? ""
      : effectiveSelection;

  const targetKind: "url" | "path" =
    !isAllSelected &&
    singleTarget &&
    !singleTarget.startsWith("http://") &&
    !singleTarget.startsWith("https://")
      ? "path"
      : "url";
  const matchingArsenal = useMemo(
    () => arsenalItems.filter((item) => item.target_types.includes(targetKind)),
    [arsenalItems, targetKind],
  );

  const hunts = useMemo(() => huntStatus?.hunts ?? [], [huntStatus]);
  const activeHunts = useMemo(() => hunts.filter((h) => h.active), [hunts]);
  const anyHunting = Boolean(huntStatus?.active);
  const selectedIsHunting = !isAllSelected && activeHunts.some((h) => h.target === singleTarget);

  const refresh = () => {
    api.probeStatus().then((s) => setStatus(s as ProbeStatus)).catch(() => {});
    api.probeRuns(30).then((r) => setRuns((r as ProbeRunRecord[]).slice().reverse())).catch(() => {});
    api.getIncidents({ status: "open" }).then((d) => setIncidents(d as Incident[])).catch(() => {});
  };

  useEffect(refresh, []);
  useEffect(() => {
    api.getTarget().then((s) => setScope(s as ScopePolicy)).catch(() => {});
  }, [scopeRefreshKey]);
  useEffect(() => {
    if (lastEvent?.type === "probe_run" || lastEvent?.type === "incident") refresh();
  }, [lastEvent]);

  useEffect(() => {
    const t0 = setTimeout(() => setNowMs(Date.now()), 0);
    const period = anyHunting ? 1000 : 15000;
    const id = setInterval(() => setNowMs(Date.now()), period);
    return () => {
      clearTimeout(t0);
      clearInterval(id);
    };
  }, [anyHunting]);

  async function runPass() {
    if (isAllSelected) return;
    onClearToolEvents();
    setRunning(true);
    onPassActiveChange(true);
    setError(null);
    try {
      const outcome = (await api.probeOnce(singleTarget || undefined, selectedItem || undefined)) as {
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
    setHuntBusy(true);
    setError(null);
    try {
      const body = isAllSelected
        ? { all_targets: true, item: selectedItem || undefined, interval_s: intervalS }
        : { target: singleTarget || undefined, item: selectedItem || undefined, interval_s: intervalS };
      const next = (await api.huntStart(body)) as HuntStatus;
      onHuntChange(next);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to start continuous hunt.");
    } finally {
      setHuntBusy(false);
    }
  }

  async function stopAllHunts() {
    setHuntBusy(true);
    setError(null);
    try {
      await Promise.resolve(onStopHunt());
      refresh();
    } finally {
      setHuntBusy(false);
    }
  }

  const authSystems = authorizedTargets.length + authorizedPaths.length;
  const stateWord = status?.circuit_open
    ? "Breaker open"
    : anyHunting
      ? "Hunting"
      : huntStatus?.state === "paused"
        ? "Paused"
        : "Standby";
  const stateColor = status?.circuit_open
    ? "text-critical"
    : anyHunting
      ? "text-signal"
      : huntStatus?.state === "paused"
        ? "text-critical"
        : "text-verify";
  // The sweep bar reads real pass history: teal = clean pass, red = failed.
  const trace = runs.slice(0, 52);

  return (
    <div className="flex flex-col gap-6">
      <section className="relative overflow-hidden rounded-lg border border-line panel-instrument">
        {anyHunting ? (
          <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden">
            <div className="scope-line absolute -inset-y-6 left-0 w-28 bg-gradient-to-r from-transparent via-signal/12 to-transparent blur-lg" />
          </div>
        ) : null}
        <div className="relative px-5 sm:px-7 py-6">
          <div className="flex items-center justify-between gap-3 mb-6">
            <div className="flex items-center gap-2.5 font-mono text-[11px] text-ink-dim min-w-0">
              <span className="inline-flex items-center gap-1.5 shrink-0">
                <span className={`w-1.5 h-1.5 rounded-[1px] shrink-0 ${anyHunting ? "bg-signal signal-breathe" : "bg-verify"}`} />
                scout
              </span>
              <span className="text-ink-faint truncate">offensive coordinator</span>
            </div>
            <StatusPill tone={anyHunting ? "signal" : huntStatus?.state === "paused" ? "critical" : "muted"} dot>
              {anyHunting
                ? `${activeHunts.length} active`
                : huntStatus?.state ?? "idle"}
            </StatusPill>
          </div>

          <div className="flex flex-wrap items-end gap-x-6 gap-y-4">
            <div className="flex items-end gap-5 min-w-0">
              <div
                className={`font-display font-bold leading-[0.82] tabular-nums ${stateColor}`}
                style={{ fontSize: "clamp(46px, 9vw, 78px)" }}
              >
                {activeHunts.length}
              </div>
              <div className="pb-2 min-w-0">
                <div className={`font-display text-[21px] sm:text-[25px] font-semibold leading-none ${stateColor}`}>
                  {stateWord}
                </div>
                <div className="text-[12.5px] text-ink-dim mt-2 leading-snug">
                  {activeHunts.length === 1 ? "hunt running" : "hunts running"} across{" "}
                  <span className="font-mono text-ink">{authSystems || 1}</span> authorized{" "}
                  {authSystems === 1 ? "system" : "systems"}
                </div>
              </div>
            </div>
          </div>

          {/* Live signal trace — each tick is a recent probe pass */}
          <div className="mt-6 readout rounded-md h-10 flex items-center justify-end gap-[2px] px-2.5 overflow-hidden">
            {trace.length === 0 ? (
              <span className="w-full text-center font-mono text-[11px] text-ink-faint">
                no passes yet — dispatch a hunt below
              </span>
            ) : (
              [...trace].reverse().map((r, i) => {
                const ok = r.outcome.ok;
                const h = 26 + ((i * 37) % 11) * 4 + (ok ? 6 : -4);
                return (
                  <span
                    key={i}
                    className={`w-[3px] rounded-[1px] shrink-0 ${ok ? "bg-verify/80" : "bg-critical/80"}`}
                    style={{ height: `${Math.max(14, Math.min(h, 60))}%` }}
                  />
                );
              })
            )}
          </div>

          {/* Instrument rail */}
          <div className="mt-4 grid grid-cols-2 sm:grid-cols-4 rounded-md overflow-hidden border border-line divide-x divide-y sm:divide-y-0 divide-line">
            {[
              { k: "passes", label: "Passes run", value: status?.pass_count ?? "—", tone: "text-ink" },
              {
                k: "breaker",
                label: "Circuit breaker",
                value: status?.circuit_open ? "Open" : "Nominal",
                tone: status?.circuit_open ? "text-critical" : "text-verify",
              },
              {
                k: "last",
                label: "Last pass",
                value: status?.last_pass_at ?? "—",
                tone: "text-ink",
                mono: true,
              },
              {
                k: "incidents",
                label: "Open incidents",
                value: incidents.length,
                tone: incidents.length > 0 ? "text-signal" : "text-ink",
              },
            ].map((seg) => (
              <div key={seg.k} className="readout px-4 py-3 min-w-0">
                <div className="font-mono text-[10.5px] text-ink-faint tracking-[0.03em] truncate">
                  {seg.label}
                </div>
                <div
                  className={`mt-1.5 font-display text-[18px] font-semibold tabular-nums leading-none truncate ${seg.tone} ${seg.mono ? "font-mono text-[14px]" : ""}`}
                >
                  {seg.value}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <Panel
        title="Offensive mission control"
        subtitle="Select an authorized target and rotate matching arsenal profiles automatically"
      >
        <div className="grid grid-cols-1 md:grid-cols-[1fr_240px_130px] gap-3 mb-3">
          <SelectInput
            value={effectiveSelection}
            onChange={(e) => {
              setSelection(e.target.value);
              setSelectedItem("");
            }}
            className="w-full"
            aria-label="Authorized target"
          >
            {authorizedTargets.length > 1 ? (
              <option value={ALL_VALUE}>
                All authorized web systems ({authorizedTargets.length} targets)
              </option>
            ) : null}
            {authorizedTargets.length > 0 ? (
              <optgroup label="Web targets">
                {authorizedTargets.map((t) => {
                  const runningHere = activeHunts.some((h) => h.target === t);
                  return (
                    <option key={t} value={t}>
                      {t}
                      {runningHere ? " (hunting)" : ""}
                    </option>
                  );
                })}
              </optgroup>
            ) : null}
            {authorizedPaths.length > 0 ? (
              <optgroup label="Codebases (local & GitHub)">
                {authorizedPaths.map((p) => {
                  const runningHere = activeHunts.some((h) => h.target === p);
                  const shortName = p.split("/").filter(Boolean).pop() ?? p;
                  return (
                    <option key={p} value={p}>
                      {shortName} — {p}
                      {runningHere ? " (scanning)" : ""}
                    </option>
                  );
                })}
              </optgroup>
            ) : null}
            <option value={CUSTOM_VALUE}>Custom URL / path…</option>
          </SelectInput>
          <SelectInput
            value={selectedItem}
            onChange={(e) => setSelectedItem(e.target.value)}
            className="w-full"
            aria-label="Arsenal selection"
          >
            <option value="">Auto-rotate all ({matchingArsenal.length})</option>
            {matchingArsenal.map((item) => (
              <option key={item.id} value={item.id}>
                {item.id} ({item.kind})
              </option>
            ))}
          </SelectInput>
          <SelectInput
            value={intervalS}
            onChange={(e) => setIntervalS(Number(e.target.value))}
            className="w-full"
            aria-label="Hunt interval"
          >
            <option value={5}>every 5s</option>
            <option value={15}>every 15s</option>
            <option value={30}>every 30s</option>
            <option value={60}>every 60s</option>
          </SelectInput>
        </div>

        {isCustomSelected ? (
          <div className="mb-3">
            <TextInput
              value={customTarget}
              onChange={(e) => setCustomTarget(e.target.value)}
              placeholder="https://authorized.example.com"
            />
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-2.5 pt-1">
          <Button
            variant="accent"
            onClick={startHunt}
            disabled={huntBusy || selectedIsHunting || (isCustomSelected && !customTarget.trim())}
          >
            {huntBusy
              ? "Starting…"
              : isAllSelected
                ? `Hunt all ${authorizedTargets.length} systems`
                : selectedIsHunting
                  ? "Already hunting"
                  : "Start continuous hunt"}
          </Button>
          <Button
            variant="default"
            onClick={runPass}
            disabled={running || passActive || huntBusy || isAllSelected || selectedIsHunting}
          >
            {running || passActive ? "Running…" : "Run 1 pass"}
          </Button>
          {activeHunts.length > 0 ? (
            <Button variant="danger" onClick={stopAllHunts} disabled={huntBusy}>
              {activeHunts.length > 1 ? `Stop all (${activeHunts.length})` : "Stop hunt"}
            </Button>
          ) : null}
        </div>

        {hunts.length > 0 ? (
          <div className="mt-5 border border-line rounded-xl divide-y divide-line bg-bg/60 overflow-hidden">
            {hunts.map((rec) => {
              const cdS =
                rec.next_pass_at && nowMs > 0
                  ? Math.max(0, Math.ceil(rec.next_pass_at - nowMs / 1000))
                  : null;
              const statusText =
                rec.state === "running_pass"
                  ? "running pass"
                  : rec.state === "waiting_interval" && cdS !== null
                    ? `next ${cdS}s`
                    : rec.state === "cooling_down" && cdS !== null
                      ? `cooldown ${cdS}s`
                      : rec.state;
              return (
                <div
                  key={rec.target ?? "default"}
                  className="px-4 py-3 flex flex-wrap items-center gap-3 text-[12.5px]"
                >
                  <StatusPill tone={huntTone(rec)} dot={rec.active}>
                    {statusText}
                  </StatusPill>
                  <span className="font-mono text-ink truncate min-w-[160px] flex-1">
                    {rec.target}
                  </span>
                  <span className="font-mono text-[11.5px] text-ink-dim tabular-nums">
                    {rec.passes_completed} pass{rec.passes_completed === 1 ? "" : "es"}
                  </span>
                  {rec.last_item_id ? (
                    <span className="font-mono text-[11.5px] text-signal truncate max-w-[180px]">
                      {rec.last_item_id}
                    </span>
                  ) : null}
                  {rec.last_angle ? (
                    <span className="font-mono text-[11px] text-ink-faint">{rec.last_angle}</span>
                  ) : null}
                  {rec.circuit_open || rec.state === "paused" ? (
                    <Button
                      size="sm"
                      variant="default"
                      onClick={() => onResetBreaker(rec.target ?? undefined)}
                    >
                      Reset breaker
                    </Button>
                  ) : null}
                  {rec.active ? (
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => onStopHunt(rec.target ?? undefined)}
                    >
                      Stop
                    </Button>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : null}

        {status?.circuit_open ? (
          <div className="mt-4 rounded-xl border border-critical-dim bg-critical/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <span className="inline-flex items-center gap-2 font-mono text-[12px] text-critical">
              <AlertIcon className="w-4 h-4 shrink-0" />
              Circuit breaker open: {status.circuit_reason ?? "target health threshold exceeded"}
            </span>
            <Button size="sm" variant="default" onClick={() => onResetBreaker()}>
              Reset breaker
            </Button>
          </div>
        ) : null}

        {error || externalError ? (
          <p className="text-critical text-[12.5px] mt-3 font-mono">{error || externalError}</p>
        ) : null}
        {status?.circuit_reason && !status?.circuit_open ? (
          <div className="mt-3">
            <KeyValue label="Circuit reason" value={status.circuit_reason} />
          </div>
        ) : null}
      </Panel>

      <ToolCoordinator
        events={liveToolEvents}
        target={
          isAllSelected
            ? `${authorizedTargets.length} authorized systems`
            : singleTarget || huntStatus?.target || status?.last_target
        }
        incidents={incidents}
        arsenalItems={arsenalItems}
        selectedTarget={isAllSelected ? null : singleTarget || null}
      />

      <Panel
        title={`Arsenal quick-fire · ${matchingArsenal.length}`}
        subtitle={`Profiles matching target type: ${targetKind}`}
        action={
          <button
            onClick={onOpenTools}
            className="inline-flex items-center gap-1 text-[12px] font-medium text-ink-dim hover:text-ink transition-colors"
          >
            All {totalTools || "—"} tools
            <ArrowUpRightIcon className="w-3.5 h-3.5" />
          </button>
        }
      >
        {matchingArsenal.length === 0 ? (
          <EmptyState>No arsenal items match target type “{targetKind}”.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {matchingArsenal.map((item) => {
              const isLast = status?.last_item_id === item.id;
              return (
                <div
                  key={item.id}
                  className={`border rounded-xl p-4 bg-surface-raised flex flex-col gap-2.5 transition-colors hover:bg-surface-hover ${
                    isLast ? "border-signal-dim" : "border-line hover:border-line-strong"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-medium text-ink truncate">
                      {item.id}
                    </span>
                    <StatusPill tone={isLast ? "signal" : "muted"}>
                      {isLast ? "last run" : item.kind}
                    </StatusPill>
                  </div>
                  <p className="text-[12.5px] text-ink-dim line-clamp-2 flex-1 leading-relaxed">
                    {item.description}
                  </p>
                  <div className="flex items-center justify-between gap-2 pt-1 border-t border-line">
                    <span className="font-mono text-[11px] text-ink-faint truncate">
                      {item.target_types.join(", ")}
                    </span>
                    <Button
                      size="sm"
                      variant="default"
                      disabled={running || passActive || isAllSelected || selectedIsHunting}
                      onClick={() => onFireArsenalItem(item.id, singleTarget || undefined)}
                    >
                      Fire
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      <Panel title="Pass history" bodyClassName="px-6 py-2">
        {runs.length === 0 ? (
          <EmptyState>No probe passes recorded yet. Run one above.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line">
            {runs.map((r, i) => {
              const itemLabel = r.actual_item || r.item || r.outcome?.result?.item_id || null;
              const angleLabel = r.angle || r.outcome?.angle?.angle_name || null;
              return (
                <li key={i} className="flex items-center gap-3.5 py-3 text-[12.5px]">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      r.outcome.ok ? "bg-verify" : "bg-critical"
                    }`}
                  />
                  <span className="font-mono text-[11.5px] text-ink-faint w-20 shrink-0 tabular-nums">
                    {timeAgo(r.ts, nowMs)}
                  </span>
                  <span className="font-mono text-ink truncate flex-1">
                    {r.target ?? "scope default"}
                    {itemLabel ? <span className="text-signal"> · {itemLabel}</span> : null}
                    {angleLabel ? <span className="text-ink-faint"> · {angleLabel}</span> : null}
                  </span>
                  <span className="text-ink-dim font-mono text-[11.5px] shrink-0 max-w-[260px] truncate">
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
