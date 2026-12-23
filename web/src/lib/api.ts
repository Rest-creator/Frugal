const KEY_STORAGE = "frugal.api_key";

export function getApiKey(): string {
  return localStorage.getItem(KEY_STORAGE) ?? "";
}

export function setApiKey(key: string): void {
  localStorage.setItem(KEY_STORAGE, key.trim());
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    ...init,
    headers: {
      "X-Frugal-Api-Key": getApiKey(),
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new ApiError(res.status, body.detail ?? res.statusText);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string }>("/health"),

  getTarget: () => request("/scout/target"),
  setTarget: (body: Record<string, unknown>) =>
    request("/scout/target", { method: "POST", body: JSON.stringify(body) }),
  verifyTarget: (target: string) =>
    request(`/scout/target/verify/${encodeURIComponent(target)}`),

  listArsenal: () => request("/scout/arsenal"),

  getIncidents: (params: Record<string, string | undefined> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v) as [string, string][],
    ).toString();
    return request(`/scout/incidents${qs ? `?${qs}` : ""}`);
  },

  probeOnce: (target?: string, item?: string) => {
    const qs = new URLSearchParams();
    if (target) qs.set("target", target);
    if (item) qs.set("item", item);
    return request(`/scout/probe/once?${qs.toString()}`, { method: "POST" });
  },
  probeStatus: () => request("/scout/probe/status"),
  probeRuns: (limit = 50) => request(`/scout/probe/runs?limit=${limit}`),

  evidenceGraph: (target?: string) =>
    request(`/scout/evidence/graph${target ? `?target=${encodeURIComponent(target)}` : ""}`),

  verifyIncident: (incidentId: string) =>
    request(`/scout/verify/${encodeURIComponent(incidentId)}`, { method: "POST" }),
  verifyAll: (target?: string) => {
    const qs = new URLSearchParams();
    if (target) qs.set("target", target);
    return request(`/scout/verify?${qs.toString()}`, { method: "POST" });
  },

  listUpgrades: () => request("/forge/upgrades"),
  evalUpgrade: (requestId?: string, deterministic = true) => {
    const qs = new URLSearchParams({ deterministic: String(deterministic) });
    if (requestId) qs.set("request_id", requestId);
    return request(`/forge/upgrades/eval?${qs.toString()}`, { method: "POST" });
  },
};

export function openEventSocket(onEvent: (ev: MessageEvent) => void): WebSocket {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  // Browsers can't set a custom header on a WS handshake, so the key goes
  // as a query param here — the one route that departs from the
  // X-Frugal-Api-Key convention; see api/events.py.
  const ws = new WebSocket(
    `${proto}://${location.host}/api/events?key=${encodeURIComponent(getApiKey())}`,
  );
  ws.onmessage = onEvent;
  return ws;
}
