import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import type {
  GithubCloneResponse,
  GithubReposResponse,
  LocalCodebasesResponse,
  ScopePolicy,
} from "../lib/types";
import {
  Button,
  EmptyState,
  KeyValue,
  PageHeader,
  Panel,
  StatusPill,
  TextInput,
} from "../components/ui";

export function ScopeView({ onScopeUpdated }: { onScopeUpdated?: () => void } = {}) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [localRes, setLocalRes] = useState<LocalCodebasesResponse | null>(null);
  const [ghRes, setGhRes] = useState<GithubReposResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [addHost, setAddHost] = useState("");
  const [addPath, setAddPath] = useState("");
  const [localFilter, setLocalFilter] = useState("");
  const [ghFilter, setGhFilter] = useState("");
  const [saving, setSaving] = useState(false);
  const [cloningRepo, setCloningRepo] = useState<string | null>(null);

  const load = () => {
    api
      .getTarget()
      .then((s) => {
        setError(null);
        setScope(s as ScopePolicy);
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Could not load scope."));
    api
      .listLocalCodebases()
      .then((r) => setLocalRes(r as LocalCodebasesResponse))
      .catch(() => {});
    api
      .listGithubRepos()
      .then((r) => setGhRes(r as GithubReposResponse))
      .catch(() => {});
  };

  useEffect(load, []);

  async function addAllowedHost() {
    if (!addHost.trim()) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const hosts = [...(scope?.allowlisted_hosts ?? []), addHost.trim()];
      const updated = (await api.setTarget({ allow_host: hosts })) as ScopePolicy;
      setScope(updated);
      setAddHost("");
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not update scope.");
    } finally {
      setSaving(false);
    }
  }

  async function addAllowedPath(pathToAdd?: string) {
    const target = (pathToAdd ?? addPath).trim();
    if (!target) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = (await api.setTarget({ add_path: [target] })) as ScopePolicy;
      setScope(updated);
      if (!pathToAdd) setAddPath("");
      setNotice(`Authorized codebase path: ${target}`);
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not authorize path.");
    } finally {
      setSaving(false);
    }
  }

  async function removeAllowedPath(pathToRemove: string) {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const next = (scope?.allowlisted_paths ?? []).filter((p) => p !== pathToRemove);
      const updated = (await api.setTarget({ allow_path: next })) as ScopePolicy;
      setScope(updated);
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not remove path.");
    } finally {
      setSaving(false);
    }
  }

  async function cloneAndAuthorize(repo: string) {
    setCloningRepo(repo);
    setError(null);
    setNotice(null);
    try {
      const res = (await api.cloneGithubRepo(repo)) as GithubCloneResponse;
      setScope(res.scope);
      setNotice(
        `${res.action === "updated" ? "Updated" : "Cloned"} & authorized ${res.repo} → ${res.path}`,
      );
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : `Failed to clone ${repo}.`);
    } finally {
      setCloningRepo(null);
    }
  }

  const allowedPaths = scope?.allowlisted_paths ?? [];
  const allowedRepos = scope?.allowlisted_repos ?? [];

  const filteredLocal = useMemo(() => {
    const q = localFilter.trim().toLowerCase();
    return (localRes?.codebases ?? []).filter(
      (c) => !q || c.name.toLowerCase().includes(q) || c.path.toLowerCase().includes(q),
    );
  }, [localRes, localFilter]);

  const filteredGh = useMemo(() => {
    const q = ghFilter.trim().toLowerCase();
    return (ghRes?.repos ?? []).filter((r) => !q || r.nameWithOwner.toLowerCase().includes(q));
  }, [ghRes, ghFilter]);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Authorization Boundary"
        title="Scope & target"
        description="Fail-closed allowlist governing every request and scan. Any host, CIDR, URL, or codebase missing from this boundary is refused before execution."
      />

      {error ? (
        <div className="rounded-xl border border-critical-dim bg-critical/10 px-4 py-3 text-[12.5px] font-mono text-critical break-words">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div className="rounded-xl border border-verify-dim bg-verify/10 px-4 py-3 text-[12.5px] font-mono text-verify break-words">
          {notice}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <Panel title="Fail-closed allowlist" bodyClassName="px-6 py-3">
          {!scope && !error ? <EmptyState>Loading scope…</EmptyState> : null}
          {scope ? (
            <div>
              <KeyValue
                label="Allowed hosts"
                value={scope.allowlisted_hosts.length ? scope.allowlisted_hosts.join(", ") : "none"}
              />
              <KeyValue
                label="Allowed CIDRs"
                value={scope.allowlisted_cidrs.length ? scope.allowlisted_cidrs.join(", ") : "none"}
              />
              <KeyValue
                label="Allowed URLs"
                value={scope.allowlisted_urls.length ? scope.allowlisted_urls.join(", ") : "none"}
              />
              <KeyValue
                label="Allowed codebases"
                value={allowedPaths.length ? allowedPaths.join(", ") : "none"}
              />
              <KeyValue
                label="Allowed GitHub repos"
                value={allowedRepos.length ? allowedRepos.join(", ") : "none"}
              />
              <KeyValue label="Blocked CIDRs" value={scope.blocked_cidrs.join(", ")} />
              <KeyValue label="Updated" value={scope.updated_at} />
            </div>
          ) : null}
        </Panel>

        <div className="flex flex-col gap-6">
          <Panel title="Rate & duration limits" bodyClassName="px-6 py-3">
            {scope ? (
              <div>
                <KeyValue label="Max requests/sec" value={scope.max_rps} />
                <KeyValue label="Max concurrency" value={scope.max_concurrency} />
                <KeyValue label="Max pass duration" value={`${scope.max_duration_s}s`} />
              </div>
            ) : (
              <EmptyState>—</EmptyState>
            )}
          </Panel>

          <Panel
            title="Authorize web host"
            subtitle="Only hosts, CIDRs, URLs, and codebases listed here can ever be probed"
          >
            <div className="flex gap-2.5">
              <TextInput
                value={addHost}
                onChange={(e) => setAddHost(e.target.value)}
                placeholder="example.com"
                onKeyDown={(e) => e.key === "Enter" && addAllowedHost()}
              />
              <Button variant="primary" onClick={addAllowedHost} disabled={saving}>
                Add host
              </Button>
            </div>
          </Panel>
        </div>
      </div>

      <Panel
        title="Local codebases"
        subtitle={localRes?.projects_root ?? "~/Projects"}
        action={
          <div className="w-56">
            <TextInput
              value={localFilter}
              onChange={(e) => setLocalFilter(e.target.value)}
              placeholder="Filter local repos…"
            />
          </div>
        }
      >
        <div className="flex flex-col sm:flex-row gap-2.5 mb-4">
          <TextInput
            value={addPath}
            onChange={(e) => setAddPath(e.target.value)}
            placeholder="/absolute/path/to/repo"
            onKeyDown={(e) => e.key === "Enter" && addAllowedPath()}
          />
          <Button onClick={() => addAllowedPath()} disabled={saving}>
            Add path
          </Button>
        </div>
        {!localRes ? (
          <EmptyState>Scanning local projects directory…</EmptyState>
        ) : filteredLocal.length === 0 ? (
          <EmptyState>No matching local directories.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 max-h-[300px] overflow-y-auto pr-1">
            {filteredLocal.map((c) => (
              <div
                key={c.path}
                className={`border rounded-xl px-4 py-3 flex items-center justify-between gap-3 bg-surface-raised transition-colors hover:bg-surface-hover ${
                  c.authorized ? "border-verify-dim" : "border-line"
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-[12.5px] font-medium text-ink truncate">
                    {c.name}
                  </div>
                  <div className="flex items-center gap-2 mt-1">
                    {c.is_git ? (
                      <span className="font-mono text-[10.5px] text-ink-faint">git</span>
                    ) : null}
                    {c.authorized ? <StatusPill tone="verify">authorized</StatusPill> : null}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant={c.authorized ? "danger" : "default"}
                  disabled={saving}
                  onClick={() => (c.authorized ? removeAllowedPath(c.path) : addAllowedPath(c.path))}
                >
                  {c.authorized ? "Remove" : "Authorize"}
                </Button>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title="GitHub repositories"
        subtitle="Cloned and authorized via authenticated gh CLI"
        action={
          ghRes?.available ? (
            <div className="w-56">
              <TextInput
                value={ghFilter}
                onChange={(e) => setGhFilter(e.target.value)}
                placeholder="Filter GitHub repos…"
              />
            </div>
          ) : null
        }
      >
        {!ghRes ? (
          <EmptyState>Checking `gh` CLI authentication…</EmptyState>
        ) : !ghRes.available ? (
          <EmptyState>
            GitHub repo listing unavailable: {ghRes.error ?? "run `gh auth login` first."}
          </EmptyState>
        ) : filteredGh.length === 0 ? (
          <EmptyState>No matching GitHub repositories.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-h-[300px] overflow-y-auto pr-1">
            {filteredGh.map((repo) => (
              <div
                key={repo.nameWithOwner}
                className={`border rounded-xl px-4 py-3 flex items-center justify-between gap-3 bg-surface-raised transition-colors hover:bg-surface-hover ${
                  repo.authorized ? "border-verify-dim" : "border-line"
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-[12.5px] font-medium text-ink truncate">
                    {repo.nameWithOwner}
                  </div>
                  <div className="flex items-center gap-2 mt-1 text-[11px] font-mono text-ink-faint">
                    <span>{repo.isPrivate ? "private" : "public"}</span>
                    <span>·</span>
                    <span>{repo.defaultBranch}</span>
                    {repo.authorized ? <StatusPill tone="verify">authorized</StatusPill> : null}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="default"
                  disabled={cloningRepo !== null}
                  onClick={() => cloneAndAuthorize(repo.nameWithOwner)}
                >
                  {cloningRepo === repo.nameWithOwner
                    ? "Cloning…"
                    : repo.authorized
                      ? "Pull & refresh"
                      : "Clone & authorize"}
                </Button>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
