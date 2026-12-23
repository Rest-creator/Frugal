import { useEffect, useState } from "react";
import { api, ApiError } from "../../lib/api";
import type { Deployment } from "../../lib/types";
import { Button, EmptyState, Panel } from "../../components/ui";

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
    <div className="flex flex-col gap-4">
      {error ? <p className="text-critical text-[12px]">{error}</p> : null}
      <Panel title={`Deployment ledger · ${deployments.length}`}>
        {deployments.length === 0 ? (
          <EmptyState>No deployments yet.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {deployments.map((d) => (
              <li key={d.deploy_id} className="py-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline gap-2">
                      <span className="font-mono text-[12px] text-ink">{d.deploy_id}</span>
                      <span className="text-[11px] text-ink-faint font-mono">{d.deployed_at}</span>
                    </div>
                    <div className="text-[12.5px] text-ink mt-1 font-mono truncate">{d.live_target}</div>
                    <div className="text-[11.5px] text-ink-dim mt-0.5">
                      candidate {d.candidate_id} · approved by {d.approved_by}
                    </div>
                    {d.approval_notes ? (
                      <div className="text-[11.5px] text-ink-faint mt-0.5 italic">"{d.approval_notes}"</div>
                    ) : null}
                  </div>
                  {confirmId === d.deploy_id ? (
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[11.5px] text-critical">Restore the pre-deploy backup?</span>
                      <Button variant="danger" onClick={() => rollback(d.deploy_id)} disabled={rollingBack === d.deploy_id}>
                        {rollingBack === d.deploy_id ? "Rolling back…" : "Confirm"}
                      </Button>
                      <Button onClick={() => setConfirmId(null)}>Cancel</Button>
                    </div>
                  ) : (
                    <Button onClick={() => setConfirmId(d.deploy_id)}>Rollback</Button>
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
