const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

export interface OverviewResponse {
  registered_domains: number;
  verified_domains: number;
  total_assets: number;
  open_findings: number;
  changes_detected: number;
  latest_completed_scan: {
    id: number;
    domain_id: number;
    root_domain: string | null;
    scan_mode: string;
    status: string;
    finished_at: string | null;
  } | null;
  recent_scans: ScanItem[];
}

export interface ScanItem {
  id: number;
  domain_id: number;
  root_domain: string;
  trigger_type?: string;
  scan_mode: string;
  status: string;
  error_summary: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
}

export interface ProjectItem {
  id: number;
  name: string;
  description: string | null;
  created_at: string;
}

export interface DomainItem {
  id: number;
  project_id: number;
  root_domain: string;
  scope_notes: string | null;
  is_active_scan_allowed: boolean;
  created_at: string;
  verification: {
    method: string;
    record_name: string;
    challenge_token: string;
    status: string;
    verified_at: string | null;
    last_checked_at: string | null;
    failure_reason: string | null;
  } | null;
}

export interface DnsRecordItem {
  record_type: string;
  value: string;
  ttl: number | null;
  resolution_status: string;
  error_detail: string | null;
  resolved_at: string;
}

export interface AssetItem {
  id: number;
  domain_id: number;
  root_domain: string;
  domain_verified: boolean;
  hostname: string;
  asset_type: string;
  source: string;
  authorization_state: string;
  lifecycle_state: string;
  dns_status: string;
  ip_addresses: string[];
  assessment_state: "not_assessed" | "completed" | "partial" | "failed" | "not_authorised";
  http_status: number | string | null;
  https_status: number | string | null;
  tls_status: string | null;
  tls_remaining_days: number | null;
  last_assessed_at: string | null;
  assessment_errors: string[];
  first_seen_at: string;
  last_seen_at: string;
  dns_records: DnsRecordItem[];
}

export interface HttpObservationItem {
  id: number;
  snapshot_id: number;
  scheme: string;
  port: number;
  target_ip: string | null;
  outcome: string;
  status_code: number | null;
  final_url: string | null;
  response_time_ms: number | null;
  redirect_chain: { from_url: string; to_url: string; status_code: number; allowed: boolean; blocked_reason?: string | null }[];
  headers: Record<string, string>;
  security_headers: Record<string, string | null>;
  error_detail: string | null;
  observed_at: string;
}

export interface TlsObservationItem {
  id: number;
  snapshot_id: number;
  port: number;
  target_ip: string | null;
  outcome: string;
  validation_passed: boolean;
  hostname_verified: boolean;
  tls_version: string | null;
  subject: string | null;
  issuer: string | null;
  not_before: string | null;
  not_after: string | null;
  remaining_days: number | null;
  subject_alternative_names: string[];
  sha256_fingerprint: string | null;
  is_self_signed: boolean | null;
  error_detail: string | null;
  observed_at: string;
}

export interface AssetObservationsResponse {
  asset_id: number;
  hostname: string;
  http_observations: HttpObservationItem[];
  tls_observations: TlsObservationItem[];
}

export interface AssetHistoryItem {
  snapshot_id: number;
  scan_run_id: number;
  observed_at: string;
  observation_state: string;
  dns: Record<string, string[]>;
  http: Record<string, unknown>;
  tls: Record<string, unknown> | null;
}

export interface FindingItem {
  id: number;
  domain_id: number;
  asset_id: number;
  asset_hostname: string;
  rule_id: string;
  category: string;
  severity: string;
  confidence: string;
  status: string;
  observation_state?: string;
  title: string;
  summary: string;
  potential_impact?: string | null;
  remediation?: string | null;
  resolution_note?: string | null;
  first_detected_at: string;
  last_detected_at: string;
  resolved_at?: string | null;
  evidence: {
    id: number;
    evidence_type: string;
    source: string;
    payload: Record<string, unknown>;
    observed_at: string;
  }[];
  events?: {
    id: number;
    event_type: string;
    previous_status: string | null;
    new_status: string | null;
    description: string;
    created_at: string;
  }[];
}

export interface FindingsOverviewItem {
  total_findings: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  new_findings_7d: number;
  resolved_findings: number;
  accepted_risks: number;
  most_affected_assets: { asset_id: number; hostname: string; unresolved_findings: number }[];
}

export interface SnapshotSummaryItem {
  id: number;
  scan_run_id: number;
  domain_id: number;
  snapshot_hash: string;
  asset_count: number;
  tool_version: string;
  discovery_source_status: string;
  is_complete: boolean;
  scan_started_at: string | null;
  scan_finished_at: string | null;
  created_at: string;
}

export interface DriftEventItem {
  hostname: string;
  event_type: string;
  category: string;
  observation_state: string;
  conclusive: boolean;
  previous_value: unknown;
  current_value: unknown;
  base_snapshot_id: number;
  target_snapshot_id: number;
  base_scan_id: number;
  target_scan_id: number;
  explanation: string;
  detected_at: string;
}

export interface DriftComparisonItem {
  base_snapshot_id: number;
  target_snapshot_id: number;
  base_scan_id: number;
  target_scan_id: number;
  comparable_for_removals: boolean;
  warnings: string[];
  events: DriftEventItem[];
  compared_at: string;
}

export interface GraphResponse {
  nodes: { id: string; label: string; type: string; metadata: Record<string, unknown> }[];
  edges: {
    id: string;
    source: string;
    target: string;
    type: string;
    drift_state?: string;
    evidence?: Record<string, unknown>;
  }[];
  truncated?: boolean;
  limit?: number;
  compare_mode?: boolean;
}

export interface InvestigationCandidateItem {
  rule_id: string;
  asset_hostname: string;
  observed_condition: string;
  supporting_evidence: Record<string, unknown>;
  first_observed: string;
  last_observed: string;
  observation_count: number;
  confidence: "low" | "medium" | "high";
  suggested_investigation: string;
}

export interface InvestigationSummaryItem {
  id: number;
  domain_id: number;
  root_domain: string;
  title: string;
  summary: string;
  rule_id: string | null;
  status: "open" | "investigating" | "resolved" | "dismissed";
  severity: "info" | "low" | "medium" | "high";
  confidence: "low" | "medium" | "high";
  resolution_note: string | null;
  asset_count: number;
  finding_count: number;
  affected_hostnames: string[];
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export interface InvestigationDetailItem extends InvestigationSummaryItem {
  evidence: Record<string, unknown>;
  assets: {
    id: number;
    hostname: string;
    source: string;
    lifecycle_state: string;
    authorization_state: string;
  }[];
  findings: {
    id: number;
    rule_id: string;
    severity: string;
    status: string;
    title: string;
    first_detected_at: string;
    last_detected_at: string;
  }[];
  notes: { id: number; author: string; body: string; created_at: string }[];
  events: { id: number; event_type: string; description: string; metadata: Record<string, unknown>; created_at: string }[];
}

export interface BackgroundJobItem {
  id: number;
  domain_id: number;
  root_domain: string;
  asset_id: number | null;
  hostname: string | null;
  job_type: string;
  status: "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
  progress_current: number;
  progress_total: number;
  attempts: number;
  max_attempts: number;
  cancel_requested: boolean;
  error_summary: string | null;
  result: Record<string, unknown> | null;
  started_at: string | null;
  finished_at: string | null;
  next_run_at: string;
  created_at: string;
}

export interface MonitoringScheduleItem {
  id: number;
  domain_id: number;
  root_domain: string;
  domain_verified: boolean;
  schedule_type: string;
  cadence: "every_6h" | "every_12h" | "daily" | "weekly" | "custom";
  interval_minutes: number;
  enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_success_at: string | null;
  last_job_id: number | null;
  created_at: string;
  updated_at: string;
}

export interface NotificationItem {
  id: number;
  domain_id: number | null;
  event_key: string;
  event_type: string;
  severity: string;
  title: string;
  message: string;
  target_link: string | null;
  is_read: boolean;
  created_at: string;
  read_at: string | null;
}

export interface AlertPreferenceItem {
  event_type: string;
  enabled: boolean;
  min_severity: "info" | "low" | "medium" | "high" | "critical";
}

export interface BackupItem {
  filename: string;
  path: string;
  created_at: string;
  size_bytes: number;
  sha256: string;
  schema_revision: string | null;
  valid: boolean;
  integrity_ok: boolean;
  schema_compatible: boolean;
  error: string | null;
}

export interface BackupListResponse {
  database_path: string;
  backup_directory: string;
  backups: BackupItem[];
}

export interface AuditEventItem {
  id: number;
  event_type: string;
  actor: string;
  object_type: string | null;
  object_id: string | null;
  result: string;
  summary: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { Accept: "application/json", "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = (await response.json()) as { error?: { message?: string } };
      if (body?.error?.message) detail = body.error.message;
    } catch {
      // ignore non-JSON body
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export const api = {
  getOverview: (signal?: AbortSignal) => apiRequest<OverviewResponse>("/api/v1/overview", { signal }),
  getAssets: (domainId?: number, signal?: AbortSignal) =>
    apiRequest<AssetItem[]>(domainId ? `/api/v1/assets?domain_id=${domainId}` : "/api/v1/assets", { signal }),
  getAssetHistory: (domainId: number, hostname: string) =>
    apiRequest<AssetHistoryItem[]>(`/api/v1/domains/${domainId}/assets/${encodeURIComponent(hostname)}/history`),
  getFindings: (domainId?: number, signal?: AbortSignal) =>
    apiRequest<FindingItem[]>(domainId ? `/api/v1/findings?domain_id=${domainId}` : "/api/v1/findings", { signal }),
  getFindingsOverview: () => apiRequest<FindingsOverviewItem>("/api/v1/findings/overview"),
  getFindingDetail: (findingId: number) => apiRequest<FindingItem>(`/api/v1/findings/${findingId}`),
  updateFinding: (findingId: number, body: { status?: string; observation_state?: string; resolution_note?: string }) =>
    apiRequest<FindingItem>(`/api/v1/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  getGraph: (domainId?: number, signal?: AbortSignal) =>
    apiRequest<GraphResponse>(domainId ? `/api/v1/graph?domain_id=${domainId}` : "/api/v1/graph", { signal }),
  getScans: (signal?: AbortSignal) => apiRequest<ScanItem[]>("/api/v1/scans", { signal }),
  getProjects: () => apiRequest<ProjectItem[]>("/api/v1/projects"),
  createProject: (name: string) =>
    apiRequest<ProjectItem>("/api/v1/projects", { method: "POST", body: JSON.stringify({ name }) }),
  getDomains: (signal?: AbortSignal) => apiRequest<DomainItem[]>("/api/v1/domains", { signal }),
  registerDomain: (project_id: number, root_domain: string) =>
    apiRequest<DomainItem>("/api/v1/domains", { method: "POST", body: JSON.stringify({ project_id, root_domain }) }),
  verifyDomain: (domainId: number) =>
    apiRequest<DomainItem>(`/api/v1/domains/${domainId}/verify`, { method: "POST" }),
  regenerateVerification: (domainId: number) =>
    apiRequest<DomainItem>(`/api/v1/domains/${domainId}/verification/regenerate`, { method: "POST" }),
  deleteDomain: (domainId: number, confirmDomain: string) =>
    apiRequest<{ deleted: boolean; domain_id: number; root_domain: string }>(
      `/api/v1/domains/${domainId}?confirm_domain=${encodeURIComponent(confirmDomain)}`,
      { method: "DELETE" },
    ),
  runDiscovery: (domainId: number, resolveDns = true) =>
    apiRequest(`/api/v1/domains/${domainId}/discover`, {
      method: "POST",
      body: JSON.stringify({ resolve_dns: resolveDns }),
    }),
  assessAsset: (assetId: number) =>
    apiRequest(`/api/v1/assets/${assetId}/assess`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  getAssetObservations: (assetId: number) =>
    apiRequest<AssetObservationsResponse>(`/api/v1/assets/${assetId}/observations`),
  getSnapshots: (domainId: number) => apiRequest<SnapshotSummaryItem[]>(`/api/v1/domains/${domainId}/snapshots`),
  compareSnapshots: (baseId: number, targetId: number) =>
    apiRequest<DriftComparisonItem>(`/api/v1/snapshots/compare?base_id=${baseId}&target_id=${targetId}`),
  getDomainInvestigationCandidates: (domainId: number) =>
    apiRequest<InvestigationCandidateItem[]>(`/api/v1/domains/${domainId}/investigations`),
  getInvestigations: (params?: { status?: string; severity?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.status && params.status !== "all") sp.set("status", params.status);
    if (params?.severity && params.severity !== "all") sp.set("severity", params.severity);
    if (params?.q?.trim()) sp.set("q", params.q.trim());
    const qs = sp.toString();
    return apiRequest<InvestigationSummaryItem[]>(qs ? `/api/v1/investigations?${qs}` : "/api/v1/investigations");
  },
  getInvestigationDetail: (id: number) =>
    apiRequest<InvestigationDetailItem>(`/api/v1/investigations/${id}`),
  createInvestigation: (body: {
    domain_id: number;
    title: string;
    summary: string;
    rule_id?: string | null;
    severity: "info" | "low" | "medium" | "high";
    confidence: "low" | "medium" | "high";
    asset_ids?: number[];
    finding_ids?: number[];
    evidence?: Record<string, unknown>;
  }) =>
    apiRequest<InvestigationDetailItem>("/api/v1/investigations", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateInvestigation: (
    id: number,
    body: {
      status?: "open" | "investigating" | "resolved" | "dismissed";
      severity?: "info" | "low" | "medium" | "high";
      confidence?: "low" | "medium" | "high";
      resolution_note?: string;
    },
  ) =>
    apiRequest<InvestigationDetailItem>(`/api/v1/investigations/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  addInvestigationNote: (id: number, body: string, author = "local-analyst") =>
    apiRequest<InvestigationDetailItem>(`/api/v1/investigations/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ author, body }),
    }),
  getJobs: () => apiRequest<BackgroundJobItem[]>("/api/v1/jobs"),
  enqueueJob: (body: { domain_id: number; job_type: string; asset_id?: number }) =>
    apiRequest<BackgroundJobItem>("/api/v1/jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelJob: (jobId: number) =>
    apiRequest<BackgroundJobItem>(`/api/v1/jobs/${jobId}/cancel`, { method: "POST" }),
  retryJob: (jobId: number) =>
    apiRequest<BackgroundJobItem>(`/api/v1/jobs/${jobId}/retry`, { method: "POST" }),
  getSchedules: () => apiRequest<MonitoringScheduleItem[]>("/api/v1/schedules"),
  createSchedule: (body: {
    domain_id: number;
    schedule_type: string;
    cadence: "every_6h" | "every_12h" | "daily" | "weekly" | "custom";
    custom_interval_minutes?: number;
  }) =>
    apiRequest<MonitoringScheduleItem>("/api/v1/schedules", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  pauseSchedule: (id: number) =>
    apiRequest<MonitoringScheduleItem>(`/api/v1/schedules/${id}/pause`, { method: "POST" }),
  resumeSchedule: (id: number) =>
    apiRequest<MonitoringScheduleItem>(`/api/v1/schedules/${id}/resume`, { method: "POST" }),
  deleteSchedule: (id: number) =>
    apiRequest<{ deleted: boolean; schedule_id: number }>(`/api/v1/schedules/${id}`, { method: "DELETE" }),
  getNotifications: (unreadOnly = false) =>
    apiRequest<NotificationItem[]>(unreadOnly ? "/api/v1/notifications?unread_only=true" : "/api/v1/notifications"),
  getUnreadCount: () => apiRequest<{ unread_count: number }>("/api/v1/notifications/unread-count"),
  markNotificationRead: (id: number) =>
    apiRequest<NotificationItem>(`/api/v1/notifications/${id}/read`, { method: "POST" }),
  markAllNotificationsRead: () =>
    apiRequest<{ marked_read: number }>("/api/v1/notifications/read-all", { method: "POST" }),
  getAlertPreferences: () => apiRequest<AlertPreferenceItem[]>("/api/v1/notifications/preferences"),
  updateAlertPreference: (pref: AlertPreferenceItem) =>
    apiRequest<AlertPreferenceItem>("/api/v1/notifications/preferences", {
      method: "PUT",
      body: JSON.stringify(pref),
    }),
  getBackups: () => apiRequest<BackupListResponse>("/api/v1/backups"),
  createBackup: () => apiRequest<BackupItem>("/api/v1/backups", { method: "POST" }),
  validateBackup: (filename: string) =>
    apiRequest<{ filename: string; valid: boolean; error: string | null }>(
      `/api/v1/backups/${encodeURIComponent(filename)}/validate`,
      { method: "POST" },
    ),
  restoreBackup: (filename: string) =>
    apiRequest<{ restored: boolean; restored_from: string; safety_backup: string }>(
      `/api/v1/backups/${encodeURIComponent(filename)}/restore`,
      { method: "POST", body: JSON.stringify({ confirm: true }) },
    ),
  getAuditEvents: (params?: { event_type?: string; result?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.event_type && params.event_type !== "all") sp.set("event_type", params.event_type);
    if (params?.result && params.result !== "all") sp.set("result", params.result);
    if (params?.q?.trim()) sp.set("q", params.q.trim());
    const qs = sp.toString();
    return apiRequest<AuditEventItem[]>(qs ? `/api/v1/audit?${qs}` : "/api/v1/audit");
  },
  getAuditExportUrl: (format: "json" | "csv") => `${API_BASE}/api/v1/audit/export?format=${format}`,
  getReportUrl: (format: "json" | "csv" | "pdf", domainId?: number, dateFrom?: string, dateTo?: string) => {
    const sp = new URLSearchParams({ format });
    if (domainId) sp.set("domain_id", String(domainId));
    if (dateFrom) sp.set("date_from", dateFrom);
    if (dateTo) sp.set("date_to", dateTo);
    return `${API_BASE}/api/v1/reports/export?${sp.toString()}`;
  },
};
