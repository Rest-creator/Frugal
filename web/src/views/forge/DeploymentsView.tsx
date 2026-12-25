import { useEffect, useState } from "react";
import { api, ApiError } from "../../lib/api";
import type { Deployment } from "../../lib/types";
import { Button, EmptyState, PageHeader, Panel } from "../../components/ui";

export function DeploymentsView() {
  const [deployments, setDeployments] = useState<Deployment[]>([]);
  const [rollingBack, setRollingBack] = useState<string | null>(null);
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    api.listDeployments().then((d) => setDeployments(d as Deployment[])).catch(() => {});
  };
  useEffect(load, []);

  async function rollback(deployId: string) {
    setRollingBack(deployId);
    setError(null);
    try {
      await api.rollbackDeploy(deployId);
      setConfirmId(null);
      load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Rollback failed.");
    } finally {
      setRollingBack(null);
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Forge · Promotion History"
        title="Deployments"
        description="Audit trail of approved patches promoted to live modules, with one-click backup rollback."
      />

      {error ? (
        <div className="rounded-xl border border-critical-dim bg-critical/10 px-4 py-3 text-[12.5px] font-mono text-critical">
          {error}
        </div>
      ) : null}

      <Panel title={`Deployment ledger · ${deployments.length}`} bodyClassName="px-6 py-2">
        {deployments.length === 0 ? (
          <EmptyState>No deployments yet.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line">
            {deployments.map((d) => (
              <li key={d.deploy_id} className="py-4">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-2.5">
                      <span className="font-mono text-[12.5px] font-medium text-ink">
                        {d.deploy_id}
                      </span>
                      <span className="text-[11.5px] text-ink-faint font-mono">
                        {d.deployed_at}
                      </span>
                    </div>
                    <div className="text-[13px] text-ink mt-1 font-mono truncate">
                      {d.live_target}
                    </div>
                    <div className="text-[12px] text-ink-dim mt-1">
                      candidate {d.candidate_id} · approved by {d.approved_by}
                    </div>
                    {d.approval_notes ? (
                      <div className="text-[12px] text-ink-faint mt-1 italic">
                        "{d.approval_notes}"
                      </div>
                    ) : null}
                  </div>
                  {confirmId === d.deploy_id ? (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <span className="text-[12px] text-critical">Restore pre-deploy backup?</span>
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={() => rollback(d.deploy_id)}
                        disabled={rollingBack === d.deploy_id}
                      >
                        {rollingBack === d.deploy_id ? "Rolling back…" : "Confirm"}
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setConfirmId(null)}>
                        Cancel
                      </Button>
                    </div>
                  ) : (
                    <Button size="sm" onClick={() => setConfirmId(d.deploy_id)}>
                      Rollback
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
