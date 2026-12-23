import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { Incident, IncidentStatus, VerifyAllResult, VerifyResult, WsEvent } from "../lib/types";
import { Button, EmptyState, Panel, SeverityBar, StatusPill } from "../components/ui";

const STATUS_TONE: Record<IncidentStatus, "verify" | "signal" | "muted"> = {
  open: "signal",
  mitigated: "verify",
  accepted_risk: "muted",
};

function VerifiedMark({ incident }: { incident: Incident }) {
  if (!incident.last_verified_at) {
    return <span className="text-ink-faint text-[11px]">never</span>;
  }
  return (
    <span className="text-verify text-[11px] font-mono" title={`Last verified ${incident.last_verified_at}`}>
      ✓ verified
    </span>
  );
}

function Drawer({
  incident,
  onClose,
  onVerify,
  verifying,
}: {
  incident: Incident;
  onClose: () => void;
  onVerify: (id: string) => void;
  verifying: boolean;
}) {
  return (
    <div className="fixed inset-0 z-10 flex justify-end">
      <div className="flex-1 bg-black/50" onClick={onClose} />
      <aside className="w-[460px] h-full bg-surface border-l border-line p-5 overflow-y-auto">
        <div className="flex items-start justify-between gap-3 mb-3">
          <div>
            <div className="font-mono text-[11.5px] text-ink-dim">{incident.incident_id}</div>
            <h3 className="font-display text-[15px] text-ink mt-0.5">{incident.title}</h3>
          </div>
          <button onClick={onClose} className="text-ink-dim hover:text-ink text-[13px]">
            Close
          </button>
        </div>
        <div className="flex items-center gap-2 mb-4">
          <SeverityBar severity={incident.severity} />
          <span className="text-[12px] text-ink-dim capitalize">{incident.severity}</span>
          <StatusPill tone={STATUS_TONE[incident.status]}>{incident.status}</StatusPill>
          <VerifiedMark incident={incident} />
        </div>
        <div className="mb-4">
          <Button variant="primary" onClick={() => onVerify(incident.incident_id)} disabled={verifying}>
            {verifying ? "Verifying…" : "Verify now"}
          </Button>
        </div>
        <dl className="text-[12.5px] flex flex-col gap-2 mb-4">
          <div>
            <dt className="text-ink-dim">Target</dt>
            <dd className="font-mono text-ink">{incident.target}</dd>
          </div>
          <div>
            <dt className="text-ink-dim">Remediation</dt>
            <dd className="text-ink">{incident.remediation || "—"}</dd>
          </div>
          <div>
            <dt className="text-ink-dim">First / last seen</dt>
            <dd className="font-mono text-ink">
              {incident.first_seen} → {incident.last_seen}
            </dd>
          </div>
        </dl>
        <div className="text-ink-dim text-[11.5px] mb-1.5">Raw evidence</div>
        <pre className="font-mono text-[11.5px] text-ink bg-bg border border-line rounded-sm p-3 overflow-x-auto whitespace-pre-wrap">
          {JSON.stringify(incident, null, 2)}
        </pre>
      </aside>
    </div>
  );
}

function VerifySummary({ result }: { result: VerifyAllResult }) {
  const order: VerifyResult["transition"][] = ["FIXED", "STILL OPEN", "REGRESSED", "STILL MITIGATED", "ERROR"];
  return (
    <div className="flex items-center gap-3 text-[12px] font-mono text-ink-dim mb-3 border border-line rounded-sm px-3 py-2">
      <span className="text-ink">Verified {result.checked}:</span>
      {order
        .filter((k) => result.counts[k])
        .map((k) => (
          <span key={k} className={k === "FIXED" ? "text-verify" : k === "STILL OPEN" ? "text-signal" : k === "REGRESSED" ? "text-critical" : "text-ink-dim"}>
            {k} {result.counts[k]}
          </span>
        ))}
    </div>
  );
}

export function IncidentsView({ lastEvent }: { lastEvent: WsEvent | null }) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [filter, setFilter] = useState<IncidentStatus | "">("");
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [summary, setSummary] = useState<VerifyAllResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    api.getIncidents({ status: filter || undefined }).then((d) => setIncidents(d as Incident[])).catch(() => {});
  };
  useEffect(load, [filter]);
  useEffect(() => {
    if (lastEvent?.type === "incident") load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastEvent]);

  async function verifyOne(id: string) {
    setVerifyingId(id);
    setError(null);
    try {
      await api.verifyIncident(id);
      const fresh = (await api.getIncidents({ status: filter || undefined })) as Incident[];
      setIncidents(fresh);
      setSelected((cur) => (cur ? fresh.find((i) => i.incident_id === cur.incident_id) ?? cur : cur));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Verification failed.");
    } finally {
      setVerifyingId(null);
    }
  }

  async function verifyAllOpen() {
    setVerifyingAll(true);
    setError(null);
    try {
      const result = (await api.verifyAll()) as VerifyAllResult;
      setSummary(result);
      load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Bulk verification failed.");
    } finally {
      setVerifyingAll(false);
    }
  }

  return (
    <>
      {summary ? <VerifySummary result={summary} /> : null}
      {error ? <p className="text-critical text-[12px] mb-3">{error}</p> : null}
      <Panel
        title={`Incident ledger · ${incidents.length}`}
        action={
          <div className="flex items-center gap-3">
            <div className="flex gap-1">
              {(["", "open", "mitigated", "accepted_risk"] as const).map((s) => (
                <button
                  key={s}
                  onClick={() => setFilter(s)}
                  className={`px-2 py-1 text-[11.5px] rounded-sm border ${
                    filter === s ? "border-signal-dim text-signal" : "border-transparent text-ink-dim hover:text-ink"
                  }`}
                >
                  {s || "all"}
                </button>
              ))}
            </div>
            <Button onClick={verifyAllOpen} disabled={verifyingAll}>
              {verifyingAll ? "Verifying…" : "Verify all open"}
            </Button>
          </div>
        }
      >
        {incidents.length === 0 ? (
          <EmptyState>No incidents match this filter.</EmptyState>
        ) : (
          <table className="w-full text-[12.5px]">
            <thead>
              <tr className="text-left text-ink-dim border-b border-line">
                <th className="font-normal pb-2 pr-3 w-5"></th>
                <th className="font-normal pb-2 pr-3">Finding</th>
                <th className="font-normal pb-2 pr-3 font-mono">Target</th>
                <th className="font-normal pb-2 pr-3">Status</th>
                <th className="font-normal pb-2 pr-3">Verified</th>
                <th className="font-normal pb-2">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr
                  key={inc.incident_id}
                  className="border-b border-line/60 last:border-0 cursor-pointer hover:bg-surface-raised"
                  onClick={() => setSelected(inc)}
                >
                  <td className="py-2 pr-3">
                    <SeverityBar severity={inc.severity} />
                  </td>
                  <td className="py-2 pr-3 text-ink">{inc.title}</td>
                  <td className="py-2 pr-3 font-mono text-ink-dim">{inc.target}</td>
                  <td className="py-2 pr-3">
                    <StatusPill tone={STATUS_TONE[inc.status]}>{inc.status}</StatusPill>
                  </td>
                  <td className="py-2 pr-3">
                    <VerifiedMark incident={inc} />
                  </td>
                  <td className="py-2 font-mono text-ink-dim">{inc.last_seen}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      {selected ? (
        <Drawer
          incident={selected}
          onClose={() => setSelected(null)}
          onVerify={verifyOne}
          verifying={verifyingId === selected.incident_id}
        />
      ) : null}
    </>
  );
}
