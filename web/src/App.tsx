import { useCallback, useEffect, useState } from "react";
import { StatusPill } from "./components/ui";
import { RunBar } from "./components/RunBar";
import { api, ApiError, getApiKey, setApiKey } from "./lib/api";
import { useEvents } from "./lib/useEvents";
import type {
  HuntStatus,
  HypothesesResponse,
  Hypothesis,
  HypothesisRunResponse,
  Incident,
  ScopePolicy,
  ToolEvent,
  ToolsCatalogResponse,
  WsEvent,
} from "./lib/types";
import { ScopeView } from "./views/ScopeView";
import { ToolsView } from "./views/ToolsView";
import { CockpitView } from "./views/CockpitView";
import { EvidenceView } from "./views/EvidenceView";
import { HypothesesView } from "./views/HypothesesView";
import { IncidentsView } from "./views/IncidentsView";
import { UpgradesView } from "./views/forge/UpgradesView";
import { DeploymentsView } from "./views/forge/DeploymentsView";

const SCOUT_TABS = [
  { id: "scope", label: "Scope & target" },
  { id: "tools", label: "Tools & arsenal" },
  { id: "cockpit", label: "1. Coordinator" },
  { id: "evidence", label: "2. Evidence graph" },
  { id: "hypotheses", label: "3. Hypotheses" },
  { id: "incidents", label: "4. Report" },
] as const;

interface BadgeCounts {
  evidence: number;
  hypotheses: number;
  report: number;
}

const FORGE_TABS = [
  { id: "upgrades", label: "Upgrade queue" },
  { id: "deployments", label: "Deployments" },
] as const;

type Mode = "scout" | "forge";
type ScoutTabId = (typeof SCOUT_TABS)[number]["id"];
type ForgeTabId = (typeof FORGE_TABS)[number]["id"];
type TabId = ScoutTabId | ForgeTabId;

function KeyGate({ onReady }: { onReady: () => void }) {
  const [value, setValue] = useState("");
  return (
    <div className="h-full flex items-center justify-center">
      <form
        className="w-[360px] border border-line bg-surface rounded-sm p-6"
        onSubmit={(e) => {
          e.preventDefault();
          setApiKey(value);
          onReady();
        }}
      >
        <h1 className="font-display text-lg text-ink mb-1">Frugal Scout</h1>
        <p className="text-ink-dim text-[12.5px] mb-4">
          Paste the operator key printed when the API server started
          (<span className="font-mono text-ink">~/.config/frugal/api_token</span>).
        </p>
        <input
          autoFocus
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="X-Frugal-Api-Key"
          className="w-full rounded-sm border border-line-strong bg-bg px-2.5 py-2 text-[12.5px] font-mono text-ink placeholder:text-ink-faint focus:border-signal-dim mb-3"
        />
        <button
          type="submit"
          className="w-full px-3 py-2 text-[12.5px] rounded-sm border border-signal-dim text-signal hover:bg-signal/10"
        >
          Connect
        </button>
      </form>
    </div>
  );
}

export default function App() {
  const [hasKey, setHasKey] = useState(() => Boolean(getApiKey()));
  const [mode, setMode] = useState<Mode>("scout");
  const [tab, setTab] = useState<TabId>("cockpit");
  const [lastIncident, setLastIncident] = useState<WsEvent | null>(null);
  const [passActive, setPassActive] = useState(false);
  const [passStartedAt, setPassStartedAt] = useState<number | null>(null);
  const [externalPassError, setExternalPassError] = useState<string | null>(null);
  const [runBarRefresh, setRunBarRefresh] = useState(0);
  const [toolEvents, setToolEvents] = useState<ToolEvent[]>([]);
  const [badgeCounts, setBadgeCounts] = useState<BadgeCounts>({ evidence: 0, hypotheses: 0, report: 0 });
  const [toolsCatalog, setToolsCatalog] = useState<ToolsCatalogResponse | null>(null);
  const [toolsLoading, setToolsLoading] = useState(false);
  const [huntStatus, setHuntStatus] = useState<HuntStatus | null>(null);
  const [scopePolicy, setScopePolicy] = useState<ScopePolicy | null>(null);

  const handleEvent = useCallback((ev: WsEvent) => {
    if (ev.type === "tool_event") {
      setToolEvents((list) => [...list.slice(-299), ev.data]);
      return;
    }
    setLastIncident(ev);
    if (ev.type === "probe_run") setRunBarRefresh((n) => n + 1);
  }, []);
  const { status } = useEvents(handleEvent, hasKey);

  const loadTools = useCallback((refresh = false) => {
    setToolsLoading(true);
    api
      .getTools(refresh)
      .then((res) => setToolsCatalog(res as ToolsCatalogResponse))
      .catch(() => {})
      .finally(() => setToolsLoading(false));
  }, []);

  useEffect(() => {
    if (!hasKey) return;
    let active = true;
    api
      .getTools(false)
      .then((res) => {
        if (active) setToolsCatalog(res as ToolsCatalogResponse);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [hasKey]);

  useEffect(() => {
    if (!hasKey) return;
    api.huntStatus().then((s) => setHuntStatus(s as HuntStatus)).catch(() => {});
    api.getTarget().then((s) => setScopePolicy(s as ScopePolicy)).catch(() => {});
  }, [hasKey, runBarRefresh]);

  useEffect(() => {
    if (!hasKey || !huntStatus?.active) return;
    const id = setInterval(() => {
      api.huntStatus().then((s) => setHuntStatus(s as HuntStatus)).catch(() => {});
    }, 2000);
    return () => clearInterval(id);
  }, [hasKey, huntStatus?.active]);

  useEffect(() => {
    if (!hasKey) return;
    Promise.all([
      api.getIncidents({ status: "open" }).catch(() => [] as Incident[]),
      api.getHypotheses().catch(() => null as HypothesesResponse | null),
    ]).then(([open, hypRes]) => {
      const openIncidents = open as Incident[];
      const hypData = hypRes as HypothesesResponse | null;
      setBadgeCounts({
        evidence: openIncidents.length,
        hypotheses: hypData ? hypData.hypotheses.length : 0,
        report: openIncidents.filter((i) => i.last_verified_at).length,
      });
    });
  }, [hasKey, runBarRefresh, lastIncident]);

  async function handleFireArsenalItem(itemId: string, target?: string) {
    setToolEvents([]);
    setExternalPassError(null);
    setPassActive(true);
    setPassStartedAt(Date.now());
    setTab("cockpit");
    try {
      const res = (await api.probeOnce(target, itemId)) as { killed?: boolean; error?: string | null };
      if (res?.killed) setExternalPassError("Pass stopped via kill switch.");
      else if (res?.error) setExternalPassError(res.error);
    } catch (e) {
      setExternalPassError(e instanceof ApiError ? e.message : `Failed to run ${itemId}.`);
    } finally {
      setPassActive(false);
      setPassStartedAt(null);
      setRunBarRefresh((n) => n + 1);
    }
  }

  async function handleResetBreaker(target?: string) {
    setExternalPassError(null);
    try {
      await api.resetBreaker(target);
      setRunBarRefresh((n) => n + 1);
    } catch (e) {
      setExternalPassError(e instanceof ApiError ? e.message : "Failed to reset circuit breaker.");
    }
  }

  async function handleStopHunt(target?: string) {
    try {
      const res = (await api.huntStop(target)) as { status: HuntStatus };
      if (res?.status) setHuntStatus(res.status);
    } catch (e) {
      setExternalPassError(e instanceof ApiError ? e.message : "Failed to stop hunt.");
    } finally {
      setRunBarRefresh((n) => n + 1);
    }
  }

  async function handleDispatchHypothesis(hyp: Hypothesis) {
    setToolEvents([]);
    setExternalPassError(null);
    setPassActive(true);
    setPassStartedAt(Date.now());
    setTab("cockpit");
    try {
      const res = (await api.runHypothesis(hyp.id)) as HypothesisRunResponse;
      if (res.outcome?.killed) {
        setExternalPassError("Pass stopped via kill switch.");
      } else if (!res.ok && res.outcome?.error) {
        setExternalPassError(res.outcome.error);
      }
    } catch (e) {
      setExternalPassError(e instanceof ApiError ? e.message : "Failed to dispatch hypothesis.");
    } finally {
      setPassActive(false);
      setPassStartedAt(null);
      setRunBarRefresh((n) => n + 1);
    }
  }

  if (!hasKey) {
    return <KeyGate onReady={() => setHasKey(true)} />;
  }

  function switchMode(next: Mode) {
    setMode(next);
    setTab(next === "scout" ? "cockpit" : "upgrades");
  }

  const tabs = mode === "scout" ? SCOUT_TABS : FORGE_TABS;

  return (
    <div className="min-h-full flex flex-col">
      <header className="border-b border-line px-5 py-3 flex items-center gap-4">
        <h1 className="font-display text-[15px] font-medium text-ink">Frugal</h1>
        <div className="flex border border-line-strong rounded-sm overflow-hidden">
          <button
            onClick={() => switchMode("scout")}
            className={`px-2.5 py-1 text-[11.5px] font-mono ${
              mode === "scout" ? "bg-signal/10 text-signal" : "text-ink-dim hover:text-ink"
            }`}
          >
            Scout
          </button>
          <button
            onClick={() => switchMode("forge")}
            className={`px-2.5 py-1 text-[11.5px] font-mono border-l border-line-strong ${
              mode === "forge" ? "bg-critical/10 text-critical" : "text-ink-dim hover:text-ink"
            }`}
          >
            Forge
          </button>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <StatusPill tone={status === "live" ? "verify" : status === "down" ? "critical" : "muted"}>
            {status === "live" ? "live" : status === "down" ? "reconnecting" : "connecting"}
          </StatusPill>
        </div>
      </header>

      {mode === "forge" ? (
        <nav className="border-b border-line px-5 flex gap-5">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`py-2.5 text-[12.5px] border-b-2 -mb-px transition-colors ${
                tab === t.id ? "border-critical text-ink" : "border-transparent text-ink-dim hover:text-ink"
              }`}
            >
              {t.label}
            </button>
          ))}
        </nav>
      ) : (
        <nav className="border-b border-line px-5 py-2.5 flex flex-wrap items-center gap-4">
          <button
            onClick={() => setTab("scope")}
            className={`text-[12px] font-mono pb-0.5 border-b transition-colors ${
              tab === "scope" ? "border-signal text-ink" : "border-transparent text-ink-dim hover:text-ink"
            }`}
          >
            Scope &amp; target
          </button>
          <button
            onClick={() => setTab("tools")}
            className={`flex items-center gap-1.5 text-[12px] font-mono pb-0.5 border-b transition-colors ${
              tab === "tools" ? "border-signal text-ink" : "border-transparent text-ink-dim hover:text-ink"
            }`}
          >
            Tools &amp; arsenal
            {toolsCatalog ? (
              <span className="font-mono text-[10.5px] px-1.5 py-[1px] rounded-sm bg-surface-raised border border-line-strong text-ink-dim">
                {toolsCatalog.tools.length}
              </span>
            ) : null}
          </button>
          <div className="w-px h-4 bg-line" />
          <div className="flex items-stretch">
            {SCOUT_TABS.filter((t) => t.id !== "scope" && t.id !== "tools").map((t, i) => {
              const count =
                t.id === "evidence"
                  ? badgeCounts.evidence
                  : t.id === "hypotheses"
                    ? badgeCounts.hypotheses
                    : t.id === "incidents"
                      ? badgeCounts.report
                      : null;
              const active = tab === t.id;
              return (
                <div key={t.id} className="flex items-center">
                  {i > 0 ? <span className="text-ink-faint px-1.5 text-[13px]">›</span> : null}
                  <button
                    onClick={() => setTab(t.id)}
                    className={`flex items-center gap-2 pl-3 pr-2.5 py-1.5 rounded-sm border-l-2 transition-colors ${
                      active ? "border-signal bg-signal/5 text-ink" : "border-transparent text-ink-dim hover:text-ink"
                    }`}
                  >
                    <span className="text-[12.5px]">{t.label}</span>
                    {active && t.id === "cockpit" && (passActive || huntStatus?.active) ? (
                      <span className="w-1.5 h-1.5 rounded-full bg-signal animate-pulse" />
                    ) : null}
                    {count !== null ? (
                      <span className="font-mono text-[10.5px] px-1.5 py-[1px] rounded-sm bg-surface-raised border border-line-strong text-ink-dim">
                        {count}
                      </span>
                    ) : null}
                  </button>
                </div>
              );
            })}
          </div>
        </nav>
      )}

      {mode === "scout" ? (
        <RunBar
          passActive={passActive}
          passStartedAt={passStartedAt}
          huntStatus={huntStatus}
          refreshKey={runBarRefresh}
          onResetBreaker={handleResetBreaker}
          onStopHunt={handleStopHunt}
        />
      ) : null}

      <main className="flex-1 px-5 py-5 max-w-[1100px] w-full mx-auto">
        {mode === "scout" ? (
          <>
            {tab === "scope" ? (
              <ScopeView onScopeUpdated={() => setRunBarRefresh((n) => n + 1)} />
            ) : null}
            {tab === "tools" ? (
              <ToolsView
                catalog={toolsCatalog}
                loading={toolsLoading}
                onRefresh={() => loadTools(true)}
                passActive={passActive || Boolean(huntStatus?.active)}
                authorizedPaths={scopePolicy?.allowlisted_paths ?? []}
                onFireArsenal={(itemId, target) => handleFireArsenalItem(itemId, target)}
              />
            ) : null}
            {tab === "cockpit" ? (
              <CockpitView
                passActive={passActive}
                huntStatus={huntStatus}
                scopeRefreshKey={runBarRefresh}
                totalTools={toolsCatalog?.tools.length ?? 0}
                arsenalItems={toolsCatalog?.arsenal ?? []}
                externalError={externalPassError}
                onPassActiveChange={(active) => {
                  setPassActive(active);
                  setPassStartedAt(active ? Date.now() : null);
                  if (active) setExternalPassError(null);
                  if (!active) setRunBarRefresh((n) => n + 1);
                }}
                onHuntChange={(next) => {
                  setHuntStatus(next);
                  setRunBarRefresh((n) => n + 1);
                }}
                onFireArsenalItem={handleFireArsenalItem}
                onResetBreaker={handleResetBreaker}
                onStopHunt={handleStopHunt}
                onOpenTools={() => setTab("tools")}
                lastEvent={lastIncident}
                liveToolEvents={toolEvents}
                onClearToolEvents={() => setToolEvents([])}
              />
            ) : null}
            {tab === "evidence" ? (
              <EvidenceView lastEvent={lastIncident} liveToolEvents={toolEvents} />
            ) : null}
            {tab === "hypotheses" ? (
              <HypothesesView
                passActive={passActive || Boolean(huntStatus?.active)}
                onDispatch={handleDispatchHypothesis}
                onHypothesesChanged={() => setRunBarRefresh((n) => n + 1)}
              />
            ) : null}
            {tab === "incidents" ? <IncidentsView lastEvent={lastIncident} /> : null}
          </>
        ) : (
          <>
            {tab === "upgrades" ? <UpgradesView /> : null}
            {tab === "deployments" ? <DeploymentsView /> : null}
          </>
        )}
      </main>
    </div>
  );
}
