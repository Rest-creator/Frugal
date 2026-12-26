import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import type {
  Incident,
  IncidentStatus,
  VerifyAllResult,
  VerifyResult,
  WsEvent,
} from "../lib/types";
import { CheckIcon, CloseIcon } from "../components/Icons";
import {
  Button,
  EmptyState,
  PageHeader,
  Panel,
  SeverityBar,
  StatusPill,
} from "../components/ui";

const STATUS_TONE: Record<IncidentStatus, "verify" | "signal" | "muted"> = {
  open: "signal",
  mitigated: "verify",
  accepted_risk: "muted",
};

function VerifiedMark({ incident }: { incident: Incident }) {
  if (!incident.last_verified_at) {
    return <span className="text-ink-faint text-[11.5px] font-mono">never</span>;
  }
  return (
    <span
      className="inline-flex items-center gap-1 text-verify text-[11.5px] font-mono"
      title={`Last verified ${incident.last_verified_at}`}
    >
      <CheckIcon className="w-3.5 h-3.5" />
      verified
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
    <div className="fixed inset-0 z-40 flex justify-end">
      <div className="flex-1 bg-black/60 backdrop-blur-xs" onClick={onClose} />
      <aside className="w-full max-w-[500px] h-full bg-surface border-l border-line p-6 overflow-y-auto shadow-2xl">
        <div className="flex items-start justify-between gap-4 mb-5">
          <div className="min-w-0">
            <div className="font-mono text-[11.5px] text-ink-faint">{incident.incident_id}</div>
            <h3 className="font-display text-[18px] font-semibold tracking-[-0.025em] text-ink mt-1 leading-snug">
              {incident.title}
            </h3>
          </div>
          <button
            onClick={onClose}
            className="inline-flex items-center justify-center w-8 h-8 rounded-lg text-ink-dim hover:text-ink hover:bg-surface-raised transition-colors shrink-0"
            aria-label="Close drawer"
          >
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 mb-6 pb-5 border-b border-line">
          <SeverityBar severity={incident.severity} />
          <span className="text-[12.5px] text-ink-dim capitalize font-medium">
            {incident.severity}
          </span>
          <StatusPill tone={STATUS_TONE[incident.status]}>{incident.status}</StatusPill>
          <VerifiedMark incident={incident} />
        </div>

        <div className="mb-6">
          <Button variant="primary" onClick={() => onVerify(incident.incident_id)} disabled={verifying}>
            {verifying ? "Verifying…" : "Verify now"}
          </Button>
        </div>

        <dl className="text-[13px] flex flex-col gap-4 mb-6">
          <div>
            <dt className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1">Target</dt>
            <dd className="font-mono text-ink break-all">{incident.target}</dd>
          </div>
          <div>
            <dt className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1">
              Remediation
            </dt>
            <dd className="text-ink-dim leading-relaxed">{incident.remediation || "—"}</dd>
          </div>
          <div>
            <dt className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1">
              First / last seen
            </dt>
            <dd className="font-mono text-ink-dim text-[12px]">
              {incident.first_seen} → {incident.last_seen}
            </dd>
          </div>
        </dl>

        <div className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-2">
          Raw evidence
        </div>
        <pre className="font-mono text-[11.5px] text-ink-dim bg-bg border border-line rounded-xl p-4 overflow-x-auto whitespace-pre-wrap leading-relaxed">
          {JSON.stringify(incident, null, 2)}
        </pre>
      </aside>
    </div>
  );
}

function VerifySummary({ result }: { result: VerifyAllResult }) {
  const order: VerifyResult["transition"][] = [
    "FIXED",
    "STILL OPEN",
    "REGRESSED",
    "STILL MITIGATED",
    "ERROR",
  ];
  return (
    <div className="flex flex-wrap items-center gap-3 text-[12px] font-mono text-ink-dim rounded-xl border border-line bg-surface px-4 py-3">
      <span className="text-ink font-medium">Verified {result.checked}:</span>
      {order
        .filter((k) => result.counts[k])
        .map((k) => (
          <span
            key={k}
            className={
              k === "FIXED"
                ? "text-verify"
                : k === "STILL OPEN"
                  ? "text-signal"
                  : k === "REGRESSED"
                    ? "text-critical"
                    : "text-ink-dim"
            }
          >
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
  const [sortBy, setSortBy] = useState<"severity" | "recent">("severity");
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [summary, setSummary] = useState<VerifyAllResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    api
      .getIncidents({ status: filter || undefined })
      .then((d) => setIncidents(d as Incident[]))
      .catch(() => {});
  };
  useEffect(load, [filter]);
  useEffect(() => {
    if (lastEvent?.type === "incident") load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastEvent]);

  const SEV_RANK: Record<string, number> = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    info: 1,
  };
  const sortedIncidents = useMemo(() => {
    const list = [...incidents];
    if (sortBy === "severity") {
      // Highest severity first; within a severity, most-recently-seen first.
      list.sort(
        (a, b) =>
          (SEV_RANK[b.severity?.toLowerCase()] ?? 0) - (SEV_RANK[a.severity?.toLowerCase()] ?? 0) ||
          String(b.last_seen).localeCompare(String(a.last_seen)),
      );
    } else {
      list.sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen)));
    }
    return list;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidents, sortBy]);
  const highOpenCount = useMemo(
    () =>
      incidents.filter(
        (i) => (i.severity?.toLowerCase() === "high" || i.severity?.toLowerCase() === "critical") && i.status === "open",
      ).length,
    [incidents],
  );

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
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Stage 04 · Verified Ledger"
        title="Report & incidents"
        description="Persistent incident ledger with deterministic re-verification and raw evidence drill-down."
        action={
          <Button variant="primary" onClick={verifyAllOpen} disabled={verifyingAll}>
            {verifyingAll ? "Verifying…" : "Verify all open"}
          </Button>
        }
      />

      {summary ? <VerifySummary result={summary} /> : null}
      {error ? (
        <div className="rounded-xl border border-critical-dim bg-critical/10 px-4 py-3 text-[12.5px] font-mono text-critical">
          {error}
        </div>
      ) : null}

      <Panel
        title={`Incident ledger · ${incidents.length}${highOpenCount ? ` · ${highOpenCount} HIGH+ open` : ""}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-xl bg-bg p-1 border border-line">
              {(["severity", "recent"] as const).map((s) => (
                <button
                  key={s}
                  onClick={() => setSortBy(s)}
                  className={`px-2.5 py-1 text-[11.5px] font-medium rounded-lg transition-all duration-150 ${
                    sortBy === s
                      ? "bg-surface-raised text-ink shadow-sm border border-line"
                      : "text-ink-dim hover:text-ink border border-transparent"
                  }`}
                >
                  {s === "severity" ? "⤓ severity" : "⤓ recent"}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap gap-1 rounded-xl bg-bg p-1 border border-line">
              {(["", "open", "mitigated", "accepted_risk"] as const).map((s) => (
                <button
                  key={s}
                  onClick={() => setFilter(s)}
                  className={`px-2.5 py-1 text-[11.5px] font-medium rounded-lg transition-all duration-150 ${
                    filter === s
                      ? "bg-surface-raised text-ink shadow-sm border border-line"
                      : "text-ink-dim hover:text-ink border border-transparent"
                  }`}
                >
                  {s ? s.replace("_", " ") : "all"}
                </button>
              ))}
            </div>
          </div>
        }
        bodyClassName="p-0"
      >
        {incidents.length === 0 ? (
          <EmptyState>No incidents match this filter.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[13px] min-w-[680px]">
              <thead>
                <tr className="text-left text-[11.5px] uppercase tracking-[0.06em] text-ink-faint border-b border-line">
                  <th className="font-medium py-3 pl-6 pr-3 w-4"></th>
                  <th className="font-medium py-3 pr-4">Finding</th>
                  <th className="font-medium py-3 pr-4">Target</th>
                  <th className="font-medium py-3 pr-4">Status</th>
                  <th className="font-medium py-3 pr-4">Verified</th>
                  <th className="font-medium py-3 pr-6 text-right">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {sortedIncidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    className="cursor-pointer hover:bg-surface-raised transition-colors"
                    onClick={() => setSelected(inc)}
                  >
                    <td className="py-3.5 pl-6 pr-3">
                      <SeverityBar severity={inc.severity} />
                    </td>
                    <td className="py-3.5 pr-4 text-ink font-medium">{inc.title}</td>
                    <td className="py-3.5 pr-4 font-mono text-[12px] text-ink-dim">{inc.target}</td>
                    <td className="py-3.5 pr-4">
                      <StatusPill tone={STATUS_TONE[inc.status]}>{inc.status}</StatusPill>
                    </td>
                    <td className="py-3.5 pr-4">
                      <VerifiedMark incident={inc} />
                    </td>
                    <td className="py-3.5 pr-6 font-mono text-[12px] text-ink-dim text-right tabular-nums">
                      {inc.last_seen}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
    </div>
  );
}
