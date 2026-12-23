import { useCallback, useState } from "react";
import { SweepIndicator } from "./components/SweepIndicator";
import { StatusPill } from "./components/ui";
import { getApiKey, setApiKey } from "./lib/api";
import { useEvents } from "./lib/useEvents";
import type { WsEvent } from "./lib/types";
import { ScopeView } from "./views/ScopeView";
import { CockpitView } from "./views/CockpitView";
import { EvidenceView } from "./views/EvidenceView";
import { IncidentsView } from "./views/IncidentsView";

const TABS = [
  { id: "scope", label: "Scope & target" },
  { id: "cockpit", label: "Live cockpit" },
  { id: "evidence", label: "Evidence" },
  { id: "incidents", label: "Incidents" },
] as const;

type TabId = (typeof TABS)[number]["id"];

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
  const [tab, setTab] = useState<TabId>("cockpit");
  const [lastIncident, setLastIncident] = useState<WsEvent | null>(null);
  const [passActive, setPassActive] = useState(false);

  const handleEvent = useCallback((ev: WsEvent) => {
    setLastIncident(ev);
  }, []);
  const { status } = useEvents(handleEvent, hasKey);

  if (!hasKey) {
    return <KeyGate onReady={() => setHasKey(true)} />;
  }

  return (
    <div className="min-h-full flex flex-col">
      <header className="border-b border-line px-5 py-3 flex items-center gap-4">
        <h1 className="font-display text-[15px] font-medium text-ink">Frugal Scout</h1>
        <div className="flex items-center gap-2 ml-2">
          <StatusPill tone={status === "live" ? "verify" : status === "down" ? "critical" : "muted"}>
            {status === "live" ? "live" : status === "down" ? "reconnecting" : "connecting"}
          </StatusPill>
        </div>
        <div className="ml-auto flex items-center gap-3">
          <SweepIndicator active={passActive} size={28} />
        </div>
      </header>

      <nav className="border-b border-line px-5 flex gap-5">
        {TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`py-2.5 text-[12.5px] border-b-2 -mb-px transition-colors ${
              tab === t.id
                ? "border-signal text-ink"
                : "border-transparent text-ink-dim hover:text-ink"
            }`}
          >
            {t.label}
          </button>
        ))}
      </nav>

      <main className="flex-1 px-5 py-5 max-w-[1100px] w-full mx-auto">
        {tab === "scope" ? <ScopeView /> : null}
        {tab === "cockpit" ? (
          <CockpitView onPassActiveChange={setPassActive} lastEvent={lastIncident} />
        ) : null}
        {tab === "evidence" ? <EvidenceView lastEvent={lastIncident} /> : null}
        {tab === "incidents" ? <IncidentsView lastEvent={lastIncident} /> : null}
      </main>
    </div>
  );
}
