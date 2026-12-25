export interface DatabaseCounts {
  projects: number;
  domains: number;
  assets: number;
  scan_runs: number;
  snapshots: number;
  findings: number;
}

export interface DatabaseHealth {
  reachable: boolean;
  state: "empty" | "populated" | "schema_missing" | "unavailable";
  message: string;
  counts: DatabaseCounts | null;
}

export interface HealthResponse {
  service: string;
  version: string;
  environment: string;
  status: "ok" | "degraded";
  database: DatabaseHealth;
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const response = await fetch(`${API_BASE}/api/v1/health`, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
  });

  if (!response.ok) {
    throw new Error(`Backend health check returned HTTP ${response.status}`);
  }

  return (await response.json()) as HealthResponse;
}
