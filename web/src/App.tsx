import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
  CloseIcon,
  FileCheckIcon,
  FrugalMark,
  LayersIcon,
  MenuIcon,
  NetworkIcon,
  RadarIcon,
  RocketIcon,
  ShieldIcon,
  SparklesIcon,
  WrenchIcon,
} from "./components/Icons";
import { Button, TextInput } from "./components/ui";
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

type Mode = "scout" | "forge";
type ScoutTabId = "scope" | "tools" | "cockpit" | "evidence" | "hypotheses" | "incidents";
type ForgeTabId = "upgrades" | "deployments";
type TabId = ScoutTabId | ForgeTabId;

interface BadgeCounts {
  evidence: number;
  hypotheses: number;
  report: number;
}

interface NavItem {
  id: TabId;
  label: string;
  stage?: string;
  icon: (props: { className?: string }) => ReactNode;
  badge?: number | null;
  liveDot?: boolean;
}

function KeyGate({ onReady, message }: { onReady: () => void; message?: string | null }) {
  const [value, setValue] = useState("");
  const [reveal, setReveal] = useState(true);
  return (
    <div className="min-h-full flex items-center justify-center px-5 py-12 bg-bg">
      <form
        className="w-full max-w-[400px] rounded-2xl border border-line bg-surface p-8 shadow-sm view-enter"
        onSubmit={(e) => {
          e.preventDefault();
          if (!value.trim()) return;
          setApiKey(value.trim());
          onReady();
        }}
      >
        {message ? (
          <div className="mb-5 rounded-xl border border-critical-dim bg-critical/10 px-3 py-2 text-[12px] text-critical">
            {message}
          </div>
        ) : null}
        <div className="flex items-center gap-2.5 mb-6">
          <FrugalMark className="w-6 h-6 text-ink" />
          <span className="font-display text-[16px] font-semibold tracking-[-0.03em] text-ink">
            Frugal
          </span>
        </div>
        <h1 className="font-display text-[22px] font-semibold tracking-[-0.03em] text-ink leading-tight mb-2">
          Operator access
        </h1>
        <p className="text-ink-dim text-[13px] leading-relaxed mb-6">
          Paste the operator key generated when the API server started (
          <span className="font-mono text-ink text-[12px]">~/.config/frugal/api_token</span>).
        </p>
        <div className="flex flex-col gap-3">
          <div className="relative">
            <TextInput
              autoFocus
              type={reveal ? "text" : "password"}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              onPaste={(e) => {
                // Some browsers block paste on password inputs; capture it
                // explicitly and trim stray whitespace/newlines so the key lands.
                const text = e.clipboardData.getData("text");
                if (text) {
                  e.preventDefault();
                  setValue(text.trim());
                }
              }}
              placeholder="X-Frugal-Api-Key"
              aria-label="Operator API Key"
              className="pr-14"
            />
            <button
              type="button"
              onClick={() => setReveal((r) => !r)}
              className="absolute right-3 top-1/2 -translate-y-1/2 font-mono text-[11px] text-ink-faint hover:text-ink"
            >
              {reveal ? "hide" : "show"}
            </button>
          </div>
          <Button type="submit" variant="primary" className="w-full py-2.5" disabled={!value.trim()}>
            Connect to workspace
          </Button>
        </div>
      </form>
    </div>
  );
}

export default function App() {
  const [hasKey, setHasKey] = useState(() => Boolean(getApiKey()));
  const [mode, setMode] = useState<Mode>("scout");
  const [tab, setTab] = useState<TabId>("cockpit");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [lastIncident, setLastIncident] = useState<WsEvent | null>(null);
  const [passActive, setPassActive] = useState(false);
  const [passStartedAt, setPassStartedAt] = useState<number | null>(null);
  const [externalPassError, setExternalPassError] = useState<string | null>(null);
  const [runBarRefresh, setRunBarRefresh] = useState(0);
  const [toolEvents, setToolEvents] = useState<ToolEvent[]>([]);
  const [badgeCounts, setBadgeCounts] = useState<BadgeCounts>({
    evidence: 0,
    hypotheses: 0,
    report: 0,
  });
  const [toolsCatalog, setToolsCatalog] = useState<ToolsCatalogResponse | null>(null);
  const [toolsLoading, setToolsLoading] = useState(false);
  const [huntStatus, setHuntStatus] = useState<HuntStatus | null>(null);
  const [scopePolicy, setScopePolicy] = useState<ScopePolicy | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  // A stored-but-rejected key used to leave every panel silently empty (each
  // load did `.catch(()=>{})`). Now a 401/403 drops back to the key gate with a
  // clear message, so a stale key is recoverable in-UI instead of a blank screen.
  const onApiError = useCallback((e: unknown) => {
    if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
      setApiKey("");
      setHasKey(false);
      setAuthError("That operator key was rejected. Paste the current key from ~/.config/frugal/api_token.");
    }
  }, []);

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
      .catch(onApiError);
    return () => {
      active = false;
    };
  }, [hasKey, onApiError]);

  useEffect(() => {
    if (!hasKey) return;
    api.huntStatus().then((s) => setHuntStatus(s as HuntStatus)).catch(onApiError);
    api.getTarget().then((s) => setScopePolicy(s as ScopePolicy)).catch(onApiError);
  }, [hasKey, runBarRefresh, onApiError]);

  // Poll hunt status continuously while signed in — faster when a pass is in
  // flight, slower when idle — so a hunt started from anywhere (UI, CLI or API)
  // shows up live without needing a manual refresh.
  useEffect(() => {
    if (!hasKey) return;
    const period = huntStatus?.active ? 2000 : 4000;
    const id = setInterval(() => {
      api.huntStatus().then((s) => setHuntStatus(s as HuntStatus)).catch(onApiError);
    }, period);
    return () => clearInterval(id);
  }, [hasKey, huntStatus?.active, onApiError]);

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
      const res = (await api.probeOnce(target, itemId)) as {
        killed?: boolean;
        error?: string | null;
      };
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
    return (
      <KeyGate
        message={authError}
        onReady={() => {
          setAuthError(null);
          setHasKey(true);
        }}
      />
    );
  }

  function switchMode(next: Mode) {
    setMode(next);
    setTab(next === "scout" ? "cockpit" : "upgrades");
    setMobileNavOpen(false);
  }

  function navigateTo(next: TabId) {
    setTab(next);
    setMobileNavOpen(false);
  }

  const scoutSetup: NavItem[] = [
    { id: "scope", label: "Scope & target", icon: ShieldIcon },
    {
      id: "tools",
      label: "Tools & arsenal",
      icon: WrenchIcon,
      badge: toolsCatalog ? toolsCatalog.tools.length : null,
    },
  ];

  const scoutPipeline: NavItem[] = [
    {
      id: "cockpit",
      label: "Coordinator",
      stage: "01",
      icon: RadarIcon,
      liveDot: Boolean(passActive || huntStatus?.active),
    },
    {
      id: "evidence",
      label: "Evidence graph",
      stage: "02",
      icon: NetworkIcon,
      badge: badgeCounts.evidence,
    },
    {
      id: "hypotheses",
      label: "Hypotheses",
      stage: "03",
      icon: SparklesIcon,
      badge: badgeCounts.hypotheses,
    },
    {
      id: "incidents",
      label: "Report",
      stage: "04",
      icon: FileCheckIcon,
      badge: badgeCounts.report,
    },
  ];

  const forgeNav: NavItem[] = [
    { id: "upgrades", label: "Upgrade queue", icon: LayersIcon },
    { id: "deployments", label: "Deployments", icon: RocketIcon },
  ];

  const renderNavItem = (item: NavItem) => {
    const active = tab === item.id;
    const Icon = item.icon;
    return (
      <button
        key={item.id}
        onClick={() => navigateTo(item.id)}
        className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] transition-all duration-150 border ${
          active
            ? "bg-surface-raised border-line text-ink font-medium shadow-sm"
            : "border-transparent text-ink-dim hover:text-ink hover:bg-surface-raised/50"
        }`}
      >
        <Icon className={`w-4 h-4 shrink-0 ${active ? "text-ink" : "text-ink-faint"}`} />
        <span className="truncate flex-1 text-left flex items-center gap-2">
          {item.stage ? (
            <span className="font-mono text-[10.5px] text-ink-faint tabular-nums">{item.stage}</span>
          ) : null}
          <span className="truncate">{item.label}</span>
        </span>
        {item.liveDot ? (
          <span className="w-1.5 h-1.5 rounded-full bg-signal animate-pulse shrink-0" />
        ) : null}
        {item.badge != null ? (
          <span
            className={`font-mono text-[10.5px] px-1.5 py-[1px] rounded-md tabular-nums ${
              active
                ? "bg-bg text-ink-dim border border-line"
                : "text-ink-faint"
            }`}
          >
            {item.badge}
          </span>
        ) : null}
      </button>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="px-5 pt-5 pb-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <FrugalMark className="w-5 h-5 text-ink" />
          <span className="font-display text-[15px] font-semibold tracking-[-0.03em] text-ink">
            Frugal
          </span>
        </div>
        <button
          onClick={() => setMobileNavOpen(false)}
          className="lg:hidden inline-flex items-center justify-center w-7 h-7 rounded-lg text-ink-dim hover:text-ink hover:bg-surface-raised"
          aria-label="Close navigation"
        >
          <CloseIcon className="w-4 h-4" />
        </button>
      </div>

      <div className="px-4 pb-5">
        <div className="grid grid-cols-2 rounded-xl bg-bg p-1 border border-line">
          <button
            onClick={() => switchMode("scout")}
            className={`py-1.5 rounded-lg text-[12px] font-medium transition-all duration-150 ${
              mode === "scout"
                ? "bg-surface-raised text-ink shadow-sm border border-line"
                : "text-ink-dim hover:text-ink border border-transparent"
            }`}
          >
            Scout
          </button>
          <button
            onClick={() => switchMode("forge")}
            className={`py-1.5 rounded-lg text-[12px] font-medium transition-all duration-150 ${
              mode === "forge"
                ? "bg-surface-raised text-ink shadow-sm border border-line"
                : "text-ink-dim hover:text-ink border border-transparent"
            }`}
          >
            Forge
          </button>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 space-y-6">
        {mode === "scout" ? (
          <>
            <div>
              <div className="text-[10.5px] uppercase tracking-[0.08em] text-ink-faint font-medium px-3 mb-2">
                Setup
              </div>
              <div className="space-y-0.5">{scoutSetup.map(renderNavItem)}</div>
            </div>
            <div>
              <div className="text-[10.5px] uppercase tracking-[0.08em] text-ink-faint font-medium px-3 mb-2">
                Pipeline
              </div>
              <div className="space-y-0.5">{scoutPipeline.map(renderNavItem)}</div>
            </div>
          </>
        ) : (
          <div>
            <div className="text-[10.5px] uppercase tracking-[0.08em] text-ink-faint font-medium px-3 mb-2">
              Self-improvement
            </div>
            <div className="space-y-0.5">{forgeNav.map(renderNavItem)}</div>
          </div>
        )}
      </nav>

      <div className="px-5 py-4 border-t border-line mt-auto flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              status === "live"
                ? "bg-verify"
                : status === "down"
                  ? "bg-critical"
                  : "bg-ink-faint animate-pulse"
            }`}
          />
          <span className="text-[12px] text-ink-dim truncate">
            {status === "live"
              ? "Live stream"
              : status === "down"
                ? "Reconnecting"
                : "Connecting"}
          </span>
        </div>
        <span className="font-mono text-[10.5px] text-ink-faint uppercase">
          {mode}
        </span>
      </div>
    </div>
  );

  return (
    <div className="min-h-full flex bg-bg">
      <aside className="hidden lg:flex flex-col w-[244px] shrink-0 h-screen sticky top-0 border-r border-line bg-surface">
        {sidebarContent}
      </aside>

      {mobileNavOpen ? (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/65 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 w-[264px] max-w-[82vw] h-full border-r border-line bg-surface flex flex-col">
            {sidebarContent}
          </aside>
        </div>
      ) : null}

      <div className="flex-1 min-w-0 flex flex-col min-h-screen">
        {mode === "scout" ? (
          <RunBar
            passActive={passActive}
            passStartedAt={passStartedAt}
            huntStatus={huntStatus}
            refreshKey={runBarRefresh}
            onResetBreaker={handleResetBreaker}
            onStopHunt={handleStopHunt}
            onOpenMobileNav={() => setMobileNavOpen(true)}
          />
        ) : (
          <header className="lg:hidden sticky top-0 z-20 bg-bg/85 backdrop-blur-md border-b border-line px-5 py-3 flex items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="inline-flex items-center justify-center w-8 h-8 rounded-lg border border-line bg-surface text-ink-dim hover:text-ink"
              aria-label="Open navigation"
            >
              <MenuIcon className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2">
              <FrugalMark className="w-4 h-4 text-ink" />
              <span className="font-display text-[14px] font-semibold tracking-[-0.02em] text-ink">
                Frugal Forge
              </span>
            </div>
          </header>
        )}

        <main className="flex-1 px-5 sm:px-8 py-7 max-w-[1240px] w-full mx-auto">
          <div key={`${mode}-${tab}`} className="view-enter">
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
          </div>
        </main>
      </div>
    </div>
  );
}
