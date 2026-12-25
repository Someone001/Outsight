import { useEffect, useMemo, useState, type FormEvent } from "react";
import { BrowserRouter, Link, Route, Routes, useParams } from "react-router-dom";
import {
  api,
  type AlertPreferenceItem,
  type AssetHistoryItem,
  type AssetItem,
  type AssetObservationsResponse,
  type AuditEventItem,
  type BackgroundJobItem,
  type BackupListResponse,
  type DomainItem,
  type DriftComparisonItem,
  type FindingItem,
  type FindingsOverviewItem,
  type GraphResponse,
  type InvestigationCandidateItem,
  type InvestigationDetailItem,
  type InvestigationSummaryItem,
  type MonitoringScheduleItem,
  type NotificationItem,
  type OverviewResponse,
  type ProjectItem,
  type ScanItem,
  type SnapshotSummaryItem,
} from "./api/client";
import { fetchHealth, type HealthResponse } from "./api/health";
import { InteractiveGraph } from "./components/InteractiveGraph";
import { AppShell } from "./components/Layout";
import { Badge, EmptyState, ErrorBanner, Panel, SkeletonRows, ToastProvider } from "./components/ui";

function OverviewPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [jobs, setJobs] = useState<BackgroundJobItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationSummaryItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      fetchHealth(controller.signal),
      api.getOverview(controller.signal),
      api.getJobs().catch(() => []),
      api.getFindings(undefined, controller.signal).catch(() => []),
      api.getInvestigations().catch(() => []),
    ])
      .then(([h, o, j, f, inv]) => {
        setHealth(h);
        setOverview(o);
        setJobs(Array.isArray(j) ? j : []);
        setFindings(Array.isArray(f) ? f : []);
        setInvestigations(Array.isArray(inv) ? inv : []);
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : "Backend unavailable.");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, []);

  if (loading) return <SkeletonRows rows={6} />;
  if (error) {
    return (
      <div className="space-y-4">
        <ErrorBanner message={`Unable to reach the backend API. ${error}`} />
      </div>
    );
  }

  const activeJobs = jobs.filter((j) => j.status === "queued" || j.status === "running");
  const failingScans = overview?.recent_scans.filter((s) => s.status === "failed").length ?? 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-[#eceef2]">Attack Surface Overview</h1>
          <p className="mt-0.5 text-xs text-[#8b93a7]">
            Real-time posture derived exclusively from stored local SQLite observations.
          </p>
        </div>
        {health && (
          <Badge
            dot
            tone={
              !health.database.reachable || health.database.state === "schema_missing"
                ? "warning"
                : "success"
            }
          >
            {health.database.reachable ? `SQLite: ${health.database.state}` : "SQLite: unavailable"}
          </Badge>
        )}
      </div>

      {health && (!health.database.reachable || health.database.state === "schema_missing") && (
        <ErrorBanner message={health.database.message} />
      )}

      {overview && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {[
              { label: "Monitored domains", value: overview.registered_domains, sub: `${overview.verified_domains} verified` },
              { label: "Discovered assets", value: overview.total_assets, sub: "In inventory" },
              { label: "Drift changes", value: overview.changes_detected, sub: "Recorded events" },
              { label: "Open findings", value: overview.open_findings, sub: "Unresolved" },
              { label: "Active jobs", value: activeJobs.length, sub: `${jobs.length} total` },
              {
                label: "Last completed",
                value: overview.latest_completed_scan ? `#${overview.latest_completed_scan.id}` : "None",
                sub: failingScans > 0 ? `${failingScans} failed` : "0 failing",
              },
            ].map((m) => (
              <div key={m.label} className="rounded-md border border-[#1e222b] bg-[#111318] px-3.5 py-3">
                <p className="text-[10px] font-medium uppercase tracking-wider text-[#6b7280]">{m.label}</p>
                <p className="mt-1 font-mono text-lg font-semibold text-[#eceef2] tabular-nums">{m.value}</p>
                <p className="mt-0.5 text-[10px] text-[#8b93a7]">{m.sub}</p>
              </div>
            ))}
          </div>

          {overview.recent_scans.length === 0 ? (
            <EmptyState
              title="No assessments have been performed yet"
              message="Register an authorised domain on Domains & Scans to begin passive Certificate Transparency discovery and DNS validation."
              action={
                <Link
                  to="/scans"
                  className="inline-flex rounded border border-sky-500/40 bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
                >
                  Open Domains &amp; Scans
                </Link>
              }
            />
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              <Panel title="Recent Scans" padded={false} actions={<Link to="/scans" className="text-[11px] text-sky-400 hover:underline">View all</Link>}>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[#1e222b] text-[10px] uppercase tracking-wider text-[#6b7280]">
                      <tr>
                        <th className="px-4 py-2">ID</th>
                        <th className="px-4 py-2">Domain</th>
                        <th className="px-4 py-2">Mode</th>
                        <th className="px-4 py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1e222b] text-[#cfd5e2]">
                      {overview.recent_scans.slice(0, 6).map((scan) => (
                        <tr key={scan.id} className="hover:bg-[#161920]/70">
                          <td className="px-4 py-2 font-mono text-[11px]">#{scan.id}</td>
                          <td className="px-4 py-2 font-mono text-[11px]">{scan.root_domain}</td>
                          <td className="px-4 py-2 text-[11px] text-[#8b93a7]">{scan.scan_mode}</td>
                          <td className="px-4 py-2">
                            <Badge
                              tone={
                                scan.status === "completed"
                                  ? "success"
                                  : scan.status === "partial"
                                    ? "warning"
                                    : scan.status === "failed"
                                      ? "critical"
                                      : "neutral"
                              }
                            >
                              {scan.status}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>

              <Panel title="Recent Findings" padded={false} actions={<Link to="/findings" className="text-[11px] text-sky-400 hover:underline">View all</Link>}>
                {findings.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-[#6b7280]">No findings recorded.</p>
                ) : (
                  <ul className="divide-y divide-[#1e222b] text-xs">
                    {findings.slice(0, 5).map((f) => (
                      <li key={f.id} className="flex items-center justify-between gap-2 px-4 py-2.5 hover:bg-[#161920]/70">
                        <div className="min-w-0">
                          <p className="truncate font-medium text-[#eceef2]">{f.title}</p>
                          <p className="truncate font-mono text-[10px] text-[#8b93a7]">{f.asset_hostname}</p>
                        </div>
                        <Badge tone={f.severity === "critical" || f.severity === "high" ? "critical" : f.severity === "medium" ? "warning" : "info"}>
                          {f.severity}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>

              <Panel title="Active &amp; Queued Jobs" padded={false}>
                {activeJobs.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-[#6b7280]">No active or queued background jobs.</p>
                ) : (
                  <ul className="divide-y divide-[#1e222b] text-xs">
                    {activeJobs.slice(0, 5).map((j) => (
                      <li key={j.id} className="flex items-center justify-between px-4 py-2.5">
                        <span className="font-mono text-[11px] text-[#dce0ea]">#{j.id} · {j.job_type}</span>
                        <Badge tone="info" dot>{j.status} {j.progress_current}/{j.progress_total}</Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>

              <Panel title="Recent Investigations" padded={false} actions={<Link to="/investigations" className="text-[11px] text-sky-400 hover:underline">View all</Link>}>
                {investigations.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-[#6b7280]">No tracked investigations.</p>
                ) : (
                  <ul className="divide-y divide-[#1e222b] text-xs">
                    {investigations.slice(0, 5).map((inv) => (
                      <li key={inv.id} className="flex items-center justify-between gap-2 px-4 py-2.5 hover:bg-[#161920]/70">
                        <Link to={`/investigations/${inv.id}`} className="truncate text-sky-400 hover:underline">
                          {inv.title}
                        </Link>
                        <Badge tone={inv.status === "resolved" ? "success" : "neutral"}>{inv.status}</Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function AssessmentBadge({ state }: { state: string }) {
  const styles: Record<string, string> = {
    completed: "border-emerald-800 bg-emerald-950/40 text-emerald-300",
    partial: "border-amber-800 bg-amber-950/40 text-amber-300",
    failed: "border-red-800 bg-red-950/40 text-red-300",
    in_progress: "border-sky-800 bg-sky-950/40 text-sky-300",
    not_authorised: "border-slate-700 bg-slate-900 text-slate-400",
    not_assessed: "border-slate-700 bg-slate-900 text-slate-300",
  };
  const labels: Record<string, string> = {
    completed: "Completed",
    partial: "Partial",
    failed: "Failed",
    in_progress: "Assessment in progress",
    not_authorised: "Not authorised",
    not_assessed: "Not assessed",
  };
  return (
    <span className={`inline-block rounded border px-2 py-0.5 text-[10px] font-medium ${styles[state] ?? styles.not_assessed}`}>
      {labels[state] ?? state}
    </span>
  );
}

function AssetsPage() {
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [search, setSearch] = useState("");
  const [dnsFilter, setDnsFilter] = useState("all");
  const [sortAsc, setSortAsc] = useState(true);
  const [assessingId, setAssessingId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAssets = (signal?: AbortSignal) =>
    api
      .getAssets(undefined, signal)
      .then(setAssets)
      .catch((err: unknown) => {
        if (!signal?.aborted) setError(err instanceof Error ? err.message : "Failed to load assets.");
      })
      .finally(() => {
        if (!signal?.aborted) setLoading(false);
      });

  useEffect(() => {
    const controller = new AbortController();
    loadAssets(controller.signal);
    return () => controller.abort();
  }, []);

  const onAssess = async (assetId: number) => {
    if (assessingId !== null) return;
    setAssessingId(assetId);
    setError(null);
    try {
      await api.assessAsset(assetId);
      await loadAssets();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Assessment failed.");
    } finally {
      setAssessingId(null);
    }
  };

  const filtered = useMemo(() => {
    return assets
      .filter((a) => (dnsFilter === "all" ? true : a.dns_status === dnsFilter))
      .filter((a) => a.hostname.toLowerCase().includes(search.trim().toLowerCase()))
      .sort((a, b) => (sortAsc ? a.hostname.localeCompare(b.hostname) : b.hostname.localeCompare(a.hostname)));
  }, [assets, search, dnsFilter, sortAsc]);

  if (loading) return <p className="text-sm text-slate-400">Loading asset inventory...</p>;

  return (
    <div className="space-y-4">
      {error && <ErrorBanner message={error} />}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold text-slate-100">Asset Inventory</h2>
        <div className="flex flex-wrap gap-2 text-xs">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname..."
            className="rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 placeholder:text-slate-500"
          />
          <select
            value={dnsFilter}
            onChange={(e) => setDnsFilter(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
          >
            <option value="all">All DNS states</option>
            <option value="resolved">Resolved</option>
            <option value="unresolved">Unresolved</option>
            <option value="failed">Failed</option>
          </select>
          <button
            type="button"
            onClick={() => setSortAsc((v) => !v)}
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200 hover:bg-slate-800"
          >
            Sort {sortAsc ? "A-Z" : "Z-A"}
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No assets recorded"
          message="No discovered assets match the current filter. Run discovery from the Scans page to populate inventory."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="px-3 py-2">Hostname</th>
                <th className="px-3 py-2">DNS</th>
                <th className="px-3 py-2">HTTP</th>
                <th className="px-3 py-2">HTTPS</th>
                <th className="px-3 py-2">TLS</th>
                <th className="px-3 py-2">Assessment</th>
                <th className="px-3 py-2">Last Assessed</th>
                <th className="px-3 py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {filtered.map((a) => {
                const isRunning = assessingId === a.id;
                return (
                  <tr key={a.id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2 font-mono text-sky-400">
                      <Link to={`/assets/${a.domain_id}/${encodeURIComponent(a.hostname)}`}>{a.hostname}</Link>
                      {a.assessment_errors.length > 0 && (
                        <p className="mt-0.5 font-sans text-[10px] text-amber-300" title={a.assessment_errors.join(" | ")}>
                          {a.assessment_errors[0].slice(0, 60)}
                        </p>
                      )}
                    </td>
                    <td className="px-3 py-2">{a.dns_status}</td>
                    <td className="px-3 py-2">{a.http_status ?? "—"}</td>
                    <td className="px-3 py-2">{a.https_status ?? "—"}</td>
                    <td className="px-3 py-2">
                      {a.tls_status
                        ? `${a.tls_status}${a.tls_remaining_days !== null ? ` (${a.tls_remaining_days}d)` : ""}`
                        : "—"}
                    </td>
                    <td className="px-3 py-2">
                      <AssessmentBadge state={isRunning ? "in_progress" : a.assessment_state} />
                    </td>
                    <td className="px-3 py-2 text-slate-400">{a.last_assessed_at ?? "—"}</td>
                    <td className="px-3 py-2">
                      <button
                        type="button"
                        disabled={!a.domain_verified || assessingId !== null}
                        onClick={() => onAssess(a.id)}
                        title={a.domain_verified ? "Run HTTP/HTTPS/TLS assessment" : "Verify domain ownership first"}
                        className="rounded border border-cyan-800 bg-cyan-950/40 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-900/50 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {isRunning ? "Assessing..." : "Assess"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AssetDetailPage() {
  const { domainId, hostname } = useParams();
  const [asset, setAsset] = useState<AssetItem | null>(null);
  const [observations, setObservations] = useState<AssetObservationsResponse | null>(null);
  const [history, setHistory] = useState<AssetHistoryItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [assessing, setAssessing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    const dId = Number(domainId);
    const host = decodeURIComponent(hostname ?? "");
    if (!dId || !host) return;
    const [allAssets, hist, fList] = await Promise.all([
      api.getAssets(dId),
      api.getAssetHistory(dId, host),
      api.getFindings(dId),
    ]);
    const found = allAssets.find((a) => a.hostname === host) ?? null;
    setAsset(found);
    setHistory(hist);
    setFindings(fList.filter((f) => f.asset_hostname === host));
    if (found) {
      const obs = await api.getAssetObservations(found.id);
      setObservations(obs);
    }
  };

  useEffect(() => {
    loadAll().catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load asset details."));
  }, [domainId, hostname]);

  const onAssess = async () => {
    if (!asset || assessing) return;
    setAssessing(true);
    setError(null);
    try {
      await api.assessAsset(asset.id);
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Assessment failed.");
    } finally {
      setAssessing(false);
    }
  };

  if (error) return <ErrorBanner message={error} />;
  if (!asset) return <EmptyState title="Asset not found" message="No stored observations exist for this hostname." />;

  const latestTls = observations?.tls_observations[0] ?? null;
  const latestHttp = observations?.http_observations.find((o) => o.scheme === "http") ?? null;
  const latestHttps = observations?.http_observations.find((o) => o.scheme === "https") ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link to="/assets" className="text-xs text-sky-400 hover:underline">
            ← Back to inventory
          </Link>
          <h2 className="mt-2 font-mono text-lg font-semibold text-slate-100">{asset.hostname}</h2>
          <p className="text-xs text-slate-400">
            Source: {asset.source} · Authorization: {asset.authorization_state} · State: {asset.lifecycle_state}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <AssessmentBadge state={assessing ? "in_progress" : asset.assessment_state} />
          <button
            type="button"
            disabled={!asset.domain_verified || assessing}
            onClick={onAssess}
            className="rounded bg-cyan-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-600 disabled:opacity-40"
          >
            {assessing ? "Assessing..." : "Assess HTTP/HTTPS/TLS"}
          </button>
        </div>
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">DNS Records</h3>
        {asset.dns_records.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">No DNS records stored yet.</p>
        ) : (
          <table className="mt-2 w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="py-1.5">Type</th>
                <th className="py-1.5">Value</th>
                <th className="py-1.5">TTL</th>
                <th className="py-1.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {asset.dns_records.map((r, i) => (
                <tr key={i}>
                  <td className="py-1.5 font-mono">{r.record_type}</td>
                  <td className="py-1.5 font-mono">{r.value || "—"}</td>
                  <td className="py-1.5">{r.ttl ?? "—"}</td>
                  <td className="py-1.5">{r.resolution_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs text-slate-300">
          <h3 className="font-semibold uppercase tracking-wider text-slate-400">HTTP / HTTPS Observations</h3>
          {!latestHttp && !latestHttps ? (
            <p className="mt-2 text-slate-500">Not assessed yet.</p>
          ) : (
            <div className="mt-2 space-y-2">
              {[latestHttp, latestHttps].map((obs, i) =>
                obs ? (
                  <div key={i} className="rounded border border-slate-800 bg-slate-950/60 p-2.5">
                    <p className="font-medium text-slate-200">
                      {obs.scheme.toUpperCase()} · {obs.outcome}
                      {obs.status_code !== null ? ` (HTTP ${obs.status_code})` : ""}
                      {obs.response_time_ms !== null ? ` · ${obs.response_time_ms}ms` : ""}
                    </p>
                    {obs.final_url && <p className="mt-0.5 font-mono text-[11px] text-slate-400">{obs.final_url}</p>}
                    {obs.error_detail && <p className="mt-0.5 text-amber-300">{obs.error_detail}</p>}
                  </div>
                ) : null,
              )}
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs text-slate-300">
          <h3 className="font-semibold uppercase tracking-wider text-slate-400">TLS Certificate</h3>
          {!latestTls ? (
            <p className="mt-2 text-slate-500">Not assessed yet.</p>
          ) : (
            <div className="mt-2 space-y-1 rounded border border-slate-800 bg-slate-950/60 p-2.5">
              <p>Outcome: {latestTls.outcome} · Valid: {String(latestTls.validation_passed)} · Hostname match: {String(latestTls.hostname_verified)}</p>
              <p>Protocol: {latestTls.tls_version ?? "—"}</p>
              <p>Subject: {latestTls.subject ?? "—"}</p>
              <p>Issuer: {latestTls.issuer ?? "—"}</p>
              <p>Valid until: {latestTls.not_after ?? "—"} ({latestTls.remaining_days ?? "—"} days)</p>
              {latestTls.error_detail && <p className="text-amber-300">{latestTls.error_detail}</p>}
            </div>
          )}
        </section>
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs text-slate-400">
        <h3 className="font-semibold uppercase tracking-wider text-slate-400">Associated Findings ({findings.length})</h3>
        {findings.length === 0 ? (
          <p className="mt-2">No findings recorded for this asset.</p>
        ) : (
          <ul className="mt-2 space-y-1 text-slate-300">
            {findings.map((f) => (
              <li key={f.id}>[{f.severity}] {f.title}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Historical Observations</h3>
        {history.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">No historical snapshots available.</p>
        ) : (
          <ul className="mt-2 space-y-2 text-xs text-slate-300">
            {history.map((h) => (
              <li key={h.snapshot_id} className="rounded border border-slate-800 bg-slate-950/60 p-2">
                Snapshot #{h.snapshot_id} (Scan #{h.scan_run_id}) · State: {h.observation_state} ·{" "}
                <span className="text-slate-400">{h.observed_at}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function GraphPage() {
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api
      .getGraph(undefined, controller.signal)
      .then(setGraph)
      .catch((err: unknown) => {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : "Failed to load graph.");
      });
    return () => controller.abort();
  }, []);

  if (error) return <ErrorBanner message={error} />;
  if (!graph) return <p className="text-sm text-slate-400">Loading infrastructure graph...</p>;

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-slate-100">Infrastructure Graph</h2>
      <InteractiveGraph data={graph} />
    </div>
  );
}

function FindingsPage() {
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [overview, setOverview] = useState<FindingsOverviewItem | null>(null);
  const [selected, setSelected] = useState<FindingItem | null>(null);
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [noteInput, setNoteInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAll = async () => {
    const [fList, ov] = await Promise.all([api.getFindings(), api.getFindingsOverview()]);
    setFindings(fList);
    setOverview(ov);
  };

  useEffect(() => {
    loadAll()
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load findings."))
      .finally(() => setLoading(false));
  }, []);

  const selectFinding = async (f: FindingItem) => {
    setSelected(f);
    setNoteInput(f.resolution_note ?? "");
    try {
      const detail = await api.getFindingDetail(f.id);
      setSelected(detail);
      setNoteInput(detail.resolution_note ?? "");
    } catch {
      // keep list snapshot
    }
  };

  const onUpdateStatus = async (nextStatus: string) => {
    if (!selected) return;
    setError(null);
    try {
      const updated = await api.updateFinding(selected.id, {
        status: nextStatus,
        resolution_note: noteInput.trim() || undefined,
      });
      setSelected(updated);
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update finding.");
    }
  };

  const filtered = useMemo(
    () =>
      findings
        .filter((f) => (statusFilter === "all" ? true : f.status === statusFilter))
        .filter((f) => (severityFilter === "all" ? true : f.severity === severityFilter)),
    [findings, statusFilter, severityFilter],
  );

  if (loading) return <p className="text-sm text-slate-400">Loading findings...</p>;

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-slate-100">Findings &amp; Risk Overview</h2>
      {error && <ErrorBanner message={error} />}

      {overview && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
          {[
            ["Critical", overview.by_severity.critical ?? 0],
            ["High", overview.by_severity.high ?? 0],
            ["Medium", overview.by_severity.medium ?? 0],
            ["Low", overview.by_severity.low ?? 0],
            ["Info", overview.by_severity.info ?? 0],
            ["Resolved", overview.resolved_findings],
            ["Accepted Risk", overview.accepted_risks],
          ].map(([label, val]) => (
            <div key={String(label)} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-[10px] uppercase tracking-wider text-slate-500">{label}</p>
              <p className="mt-1 text-lg font-semibold text-slate-100">{val}</p>
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-wrap gap-2 text-xs">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="in_progress">In progress</option>
          <option value="resolved">Resolved</option>
          <option value="accepted_risk">Accepted risk</option>
          <option value="false_positive">False positive</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No findings match"
          message="Only evidence-backed findings from real assessments appear here."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1fr_360px]">
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-500">
                <tr>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Confidence</th>
                  <th className="px-3 py-2">Asset</th>
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-slate-300">
                {filtered.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => selectFinding(f)}
                    className={`cursor-pointer hover:bg-slate-800/50 ${selected?.id === f.id ? "bg-slate-800/40" : ""}`}
                  >
                    <td className="px-3 py-2 uppercase">{f.severity}</td>
                    <td className="px-3 py-2 capitalize text-slate-400">{f.confidence}</td>
                    <td className="px-3 py-2 font-mono">{f.asset_hostname}</td>
                    <td className="px-3 py-2">{f.rule_id}</td>
                    <td className="px-3 py-2">{f.status.replaceAll("_", " ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <aside className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs">
            <h3 className="font-semibold text-slate-200">Finding Details &amp; Evidence</h3>
            {selected ? (
              <div className="space-y-2.5 text-slate-300">
                <p className="font-medium text-white">{selected.title}</p>
                <p className="text-slate-400">{selected.summary}</p>
                <p className="text-[11px] text-slate-500">
                  Observation state: {selected.observation_state ?? "observed"} · Confidence: {selected.confidence}
                </p>
                {selected.remediation && (
                  <p className="rounded bg-slate-950 p-2 text-[11px] text-slate-300">
                    <span className="font-semibold text-slate-400">Remediation:</span> {selected.remediation}
                  </p>
                )}
                <textarea
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Resolution note..."
                  rows={2}
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2 text-[11px] text-slate-200"
                />
                <div className="flex flex-wrap gap-1.5">
                  {["open", "acknowledged", "in_progress", "resolved", "accepted_risk", "false_positive"].map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => onUpdateStatus(st)}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[10px] capitalize hover:bg-slate-800"
                    >
                      {st.replaceAll("_", " ")}
                    </button>
                  ))}
                </div>
                <pre className="overflow-auto rounded bg-slate-950 p-2 text-[10px] text-slate-300">
                  {JSON.stringify(selected.evidence, null, 2)}
                </pre>
                {selected.events && selected.events.length > 0 && (
                  <div className="space-y-1">
                    <p className="text-[10px] font-semibold uppercase text-slate-500">History</p>
                    {selected.events.map((ev) => (
                      <p key={ev.id} className="text-[10px] text-slate-400">
                        {ev.description} ({ev.created_at})
                      </p>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <p className="text-slate-500">Select a finding to inspect evidence, remediation, and lifecycle history.</p>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}

function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationSummaryItem[]>([]);
  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [candidates, setCandidates] = useState<{ domainId: number; item: InvestigationCandidateItem }[]>([]);
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadList = async () => {
    const [list, doms] = await Promise.all([
      api.getInvestigations({ status: statusFilter, severity: severityFilter, q: search }),
      api.getDomains(),
    ]);
    setInvestigations(list);
    setDomains(doms);
    const candLists = await Promise.all(
      doms.map(async (d) => ({
        domainId: d.id,
        items: await api.getDomainInvestigationCandidates(d.id).catch(() => []),
      })),
    );
    setCandidates(candLists.flatMap((g) => g.items.map((item) => ({ domainId: g.domainId, item }))));
  };

  useEffect(() => {
    setLoading(true);
    loadList()
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load investigations."))
      .finally(() => setLoading(false));
  }, [statusFilter, severityFilter, search]);

  const onPromoteCandidate = async (domainId: number, cand: InvestigationCandidateItem) => {
    setError(null);
    try {
      const assets = await api.getAssets(domainId);
      const matched = assets.find((a) => a.hostname === cand.asset_hostname);
      await api.createInvestigation({
        domain_id: domainId,
        title: `${cand.rule_id.replaceAll("_", " ")} — ${cand.asset_hostname}`,
        summary: cand.observed_condition,
        rule_id: cand.rule_id,
        severity: cand.rule_id === "expiring_tls_certificate" ? "medium" : "info",
        confidence: cand.confidence,
        asset_ids: matched ? [matched.id] : [],
        evidence: {
          supporting_evidence: cand.supporting_evidence,
          first_observed: cand.first_observed,
          last_observed: cand.last_observed,
          observation_count: cand.observation_count,
          suggested_investigation: cand.suggested_investigation,
        },
      });
      await loadList();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create investigation.");
    }
  };

  const counts = {
    open: investigations.filter((i) => i.status === "open").length,
    investigating: investigations.filter((i) => i.status === "investigating").length,
    resolved: investigations.filter((i) => i.status === "resolved").length,
    dismissed: investigations.filter((i) => i.status === "dismissed").length,
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Investigations</h2>
          <p className="text-xs text-slate-400">
            Track forgotten-infrastructure candidates and analyst reviews (severity is tracked separately from confidence).
          </p>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          ["Open", counts.open],
          ["Investigating", counts.investigating],
          ["Resolved", counts.resolved],
          ["Dismissed", counts.dismissed],
        ].map(([label, val]) => (
          <div key={String(label)} className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-[11px] uppercase tracking-wider text-slate-500">{label}</p>
            <p className="mt-1 text-xl font-semibold text-slate-100">{val}</p>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2 text-xs">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search title, summary, or asset..."
          className="min-w-[220px] flex-1 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 placeholder:text-slate-500"
        />
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
        >
          <option value="all">All severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>

      {loading ? (
        <p className="text-xs text-slate-400">Loading investigations...</p>
      ) : investigations.length === 0 ? (
        <EmptyState
          title="No tracked investigations"
          message="Promote a suspicious candidate below or link existing findings to start an analyst investigation."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2">Title</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2">Confidence</th>
                <th className="px-4 py-2">Assets</th>
                <th className="px-4 py-2">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {investigations.map((inv) => (
                <tr key={inv.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2 font-medium text-sky-400">
                    <Link to={`/investigations/${inv.id}`}>{inv.title}</Link>
                  </td>
                  <td className="px-4 py-2 capitalize">{inv.status}</td>
                  <td className="px-4 py-2 uppercase">{inv.severity}</td>
                  <td className="px-4 py-2 capitalize text-slate-400">{inv.confidence}</td>
                  <td className="px-4 py-2 font-mono">{inv.affected_hostnames.join(", ") || "—"}</td>
                  <td className="px-4 py-2 text-slate-400">{inv.updated_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {domains.length > 0 && candidates.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Detected Investigation Candidates (not confirmed vulnerabilities)
          </h3>
          <ul className="mt-3 space-y-2 text-xs">
            {candidates.map(({ domainId, item }, idx) => (
              <li
                key={`${domainId}-${item.rule_id}-${item.asset_hostname}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 bg-slate-950/60 p-3"
              >
                <div>
                  <p className="font-mono text-sky-400">
                    {item.asset_hostname} · <span className="text-slate-300">{item.rule_id}</span>
                  </p>
                  <p className="mt-0.5 text-slate-400">{item.observed_condition}</p>
                  <p className="mt-0.5 text-[11px] text-slate-500">
                    Confidence: {item.confidence} · Observations: {item.observation_count}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onPromoteCandidate(domainId, item)}
                  className="rounded border border-sky-800 bg-sky-950/40 px-3 py-1.5 text-sky-300 hover:bg-sky-900/50"
                >
                  Open Investigation
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function InvestigationDetailPage() {
  const { investigationId } = useParams();
  const [inv, setInv] = useState<InvestigationDetailItem | null>(null);
  const [noteText, setNoteText] = useState("");
  const [resolutionText, setResolutionText] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadDetail = () => {
    const id = Number(investigationId);
    if (!id) return Promise.resolve();
    return api
      .getInvestigationDetail(id)
      .then((d) => {
        setInv(d);
        setResolutionText(d.resolution_note ?? "");
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load investigation."));
  };

  useEffect(() => {
    loadDetail();
  }, [investigationId]);

  const onTransition = async (nextStatus: "open" | "investigating" | "resolved" | "dismissed") => {
    if (!inv) return;
    setError(null);
    try {
      const updated = await api.updateInvestigation(inv.id, {
        status: nextStatus,
        resolution_note: resolutionText.trim() || undefined,
      });
      setInv(updated);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update investigation.");
    }
  };

  const onAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!inv || !noteText.trim()) return;
    setError(null);
    try {
      const updated = await api.addInvestigationNote(inv.id, noteText.trim());
      setInv(updated);
      setNoteText("");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to add note.");
    }
  };

  if (error) return <ErrorBanner message={error} />;
  if (!inv) return <p className="text-xs text-slate-400">Loading investigation details...</p>;

  return (
    <div className="space-y-6 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link to="/investigations" className="text-sky-400 hover:underline">
            ← Back to investigations
          </Link>
          <h2 className="mt-2 text-lg font-semibold text-slate-100">{inv.title}</h2>
          <p className="mt-1 text-slate-400">{inv.summary}</p>
          <p className="mt-1 text-slate-500">
            Status: <span className="capitalize text-slate-200">{inv.status}</span> · Severity:{" "}
            <span className="uppercase text-slate-200">{inv.severity}</span> · Confidence:{" "}
            <span className="capitalize text-slate-200">{inv.confidence}</span> · Updated: {inv.updated_at}
            {inv.resolved_at && ` · Resolved: ${inv.resolved_at}`}
          </p>
        </div>
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="font-semibold uppercase tracking-wider text-slate-400">Resolution &amp; Status Actions</h3>
        <textarea
          value={resolutionText}
          onChange={(e) => setResolutionText(e.target.value)}
          placeholder="Optional resolution or dismissal explanation..."
          rows={2}
          className="mt-2 w-full rounded border border-slate-700 bg-slate-950 p-2 text-slate-200"
        />
        <div className="mt-2 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onTransition("investigating")}
            className="rounded border border-sky-800 bg-sky-950/40 px-3 py-1.5 text-sky-300 hover:bg-sky-900/50"
          >
            Mark Investigating
          </button>
          <button
            type="button"
            onClick={() => onTransition("resolved")}
            className="rounded border border-emerald-800 bg-emerald-950/40 px-3 py-1.5 text-emerald-300 hover:bg-emerald-900/50"
          >
            Resolve
          </button>
          <button
            type="button"
            onClick={() => onTransition("dismissed")}
            className="rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-300 hover:bg-slate-800"
          >
            Dismiss
          </button>
          <button
            type="button"
            onClick={() => onTransition("open")}
            className="rounded border border-amber-800 bg-amber-950/30 px-3 py-1.5 text-amber-300 hover:bg-amber-900/40"
          >
            Reopen
          </button>
        </div>
      </section>

      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="font-semibold uppercase tracking-wider text-slate-400">Affected Assets ({inv.assets.length})</h3>
          {inv.assets.length === 0 ? (
            <p className="mt-2 text-slate-500">No linked assets.</p>
          ) : (
            <ul className="mt-2 space-y-1 font-mono text-sky-400">
              {inv.assets.map((a) => (
                <li key={a.id}>
                  <Link to={`/assets/${inv.domain_id}/${encodeURIComponent(a.hostname)}`}>{a.hostname}</Link>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
          <h3 className="font-semibold uppercase tracking-wider text-slate-400">Linked Findings ({inv.findings.length})</h3>
          {inv.findings.length === 0 ? (
            <p className="mt-2 text-slate-500">No linked findings.</p>
          ) : (
            <ul className="mt-2 space-y-1 text-slate-300">
              {inv.findings.map((f) => (
                <li key={f.id}>[{f.severity.toUpperCase()}] {f.title}</li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="font-semibold uppercase tracking-wider text-slate-400">Preserved Evidence</h3>
        <pre className="mt-2 overflow-auto rounded bg-slate-950 p-3 text-[11px] text-slate-300">
          {JSON.stringify(inv.evidence, null, 2)}
        </pre>
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="font-semibold uppercase tracking-wider text-slate-400">Analyst Notes ({inv.notes.length})</h3>
        <form onSubmit={onAddNote} className="mt-2 flex gap-2">
          <input
            type="text"
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
            placeholder="Add analyst observation or follow-up..."
            className="flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-200"
          />
          <button type="submit" className="rounded bg-sky-600 px-3 py-1.5 font-medium text-white hover:bg-sky-500">
            Add Note
          </button>
        </form>
        <ul className="mt-3 space-y-2">
          {inv.notes.map((n) => (
            <li key={n.id} className="rounded border border-slate-800 bg-slate-950/60 p-2.5 text-slate-300">
              <p>{n.body}</p>
              <p className="mt-1 text-[10px] text-slate-500">
                {n.author} · {n.created_at}
              </p>
            </li>
          ))}
        </ul>
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="font-semibold uppercase tracking-wider text-slate-400">Historical Timeline</h3>
        <ul className="mt-2 space-y-1.5 text-slate-300">
          {inv.events.map((ev) => (
            <li key={ev.id} className="rounded border border-slate-800 bg-slate-950/50 p-2">
              <span className="font-mono text-sky-400">{ev.event_type}</span> — {ev.description}{" "}
              <span className="text-slate-500">({ev.created_at})</span>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

function DriftPage() {
  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [domainId, setDomainId] = useState<number | null>(null);
  const [snapshots, setSnapshots] = useState<SnapshotSummaryItem[]>([]);
  const [baseId, setBaseId] = useState<number | null>(null);
  const [targetId, setTargetId] = useState<number | null>(null);
  const [comparison, setComparison] = useState<DriftComparisonItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getDomains()
      .then((list) => {
        setDomains(list);
        if (list.length > 0) setDomainId(list[0].id);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load domains."));
  }, []);

  useEffect(() => {
    if (!domainId) return;
    api
      .getSnapshots(domainId)
      .then((snaps) => {
        setSnapshots(snaps);
        if (snaps.length >= 2) {
          setTargetId(snaps[0].id);
          setBaseId(snaps[1].id);
        }
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load snapshots."));
  }, [domainId]);

  const onCompare = () => {
    if (!baseId || !targetId) return;
    setError(null);
    api
      .compareSnapshots(baseId, targetId)
      .then(setComparison)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Comparison failed."));
  };

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-slate-100">Drift Timeline</h2>
      {error && <ErrorBanner message={error} />}
      {domains.length === 0 ? (
        <EmptyState
          title="No snapshots available"
          message="Register a domain and run at least two scans to compare exposure drift."
        />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={domainId ?? ""}
              onChange={(e) => setDomainId(Number(e.target.value))}
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
            >
              {domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.root_domain}
                </option>
              ))}
            </select>
            <select
              value={baseId ?? ""}
              onChange={(e) => setBaseId(Number(e.target.value))}
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
            >
              <option value="">Base snapshot...</option>
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} ({s.discovery_source_status})
                </option>
              ))}
            </select>
            <select
              value={targetId ?? ""}
              onChange={(e) => setTargetId(Number(e.target.value))}
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
            >
              <option value="">Target snapshot...</option>
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} ({s.discovery_source_status})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={onCompare}
              disabled={!baseId || !targetId}
              className="rounded bg-sky-600 px-3 py-1.5 font-medium text-white hover:bg-sky-500 disabled:opacity-50"
            >
              Compare
            </button>
          </div>

          {comparison && (
            <div className="space-y-3">
              {comparison.warnings.map((w, i) => (
                <div key={i} className="rounded border border-amber-900/60 bg-amber-950/30 p-3 text-xs text-amber-200">
                  {w}
                </div>
              ))}
              {comparison.events.length === 0 ? (
                <EmptyState title="No changes detected" message="Both snapshots contain identical observations." />
              ) : (
                <ul className="space-y-2 text-xs">
                  {comparison.events.map((ev, i) => (
                    <li key={i} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-slate-300">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-sky-400">{ev.hostname}</span>
                        <span className="rounded border border-slate-700 px-2 py-0.5 text-[10px] uppercase">
                          {ev.event_type} · {ev.conclusive ? "conclusive" : "inconclusive"}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400">{ev.explanation}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ScansPage() {
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [jobs, setJobs] = useState<BackgroundJobItem[]>([]);
  const [domainInput, setDomainInput] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [runningDomainId, setRunningDomainId] = useState<number | null>(null);
  const [regenTarget, setRegenTarget] = useState<DomainItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DomainItem | null>(null);
  const [deleteConfirmText, setDeleteConfirmText] = useState("");
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = async () => {
    const [p, d, s, j] = await Promise.all([api.getProjects(), api.getDomains(), api.getScans(), api.getJobs()]);
    setProjects(p);
    setDomains(d);
    setScans(s);
    setJobs(j);
  };

  useEffect(() => {
    reload().catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load scan data."));
  }, []);

  useEffect(() => {
    const hasActive = jobs.some((j) => j.status === "queued" || j.status === "running");
    if (!hasActive) return;
    const timer = setInterval(() => {
      api.getJobs().then(setJobs).catch(() => undefined);
    }, 5000);
    return () => clearInterval(timer);
  }, [jobs]);

  const onRegister = async (e: FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      let projectId = projects[0]?.id;
      if (!projectId) {
        const created = await api.createProject("Default");
        projectId = created.id;
      }
      await api.registerDomain(projectId, domainInput.trim());
      setDomainInput("");
      await reload();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Domain registration failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const onVerify = async (id: number) => {
    setError(null);
    try {
      await api.verifyDomain(id);
      await reload();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Verification failed.");
    }
  };

  const onConfirmRegenerate = async () => {
    if (!regenTarget) return;
    setError(null);
    try {
      await api.regenerateVerification(regenTarget.id);
      setRegenTarget(null);
      await reload();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to regenerate verification token.");
    }
  };

  const onConfirmDelete = async () => {
    if (!deleteTarget || deleteConfirmText.trim().toLowerCase() !== deleteTarget.root_domain.toLowerCase()) return;
    setError(null);
    try {
      await api.deleteDomain(deleteTarget.id, deleteConfirmText.trim());
      setDeleteTarget(null);
      setDeleteConfirmText("");
      await reload();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to delete domain.");
    }
  };

  const onCopyValue = (domainId: number, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => undefined);
    setCopiedId(domainId);
    setTimeout(() => setCopiedId((curr) => (curr === domainId ? null : curr)), 2000);
  };

  const onDiscover = async (id: number) => {
    if (runningDomainId !== null) return;
    setRunningDomainId(id);
    setError(null);
    try {
      await api.runDiscovery(id, true);
      await reload();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Discovery scan failed.");
    } finally {
      setRunningDomainId(null);
    }
  };

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold text-slate-100">Domain &amp; Scan Management</h2>
      {error && <ErrorBanner message={error} />}

      <form onSubmit={onRegister} className="flex flex-wrap gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <input
          type="text"
          value={domainInput}
          onChange={(e) => setDomainInput(e.target.value)}
          placeholder="Register root domain (e.g. your-domain.org)"
          className="min-w-[260px] flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
        />
        <button
          type="submit"
          disabled={submitting}
          className="rounded bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
        >
          {submitting ? "Registering..." : "Register Domain"}
        </button>
      </form>

      {domains.length === 0 ? (
        <EmptyState title="No domains registered" message="Register a root domain above to generate a DNS TXT ownership challenge." />
      ) : (
        <div className="space-y-3">
          {domains.map((d) => (
            <div key={d.id} className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="font-mono text-sm font-semibold text-slate-100">{d.root_domain}</p>
                  <p className="mt-0.5 text-slate-400">
                    Ownership:{" "}
                    <span className={d.is_active_scan_allowed ? "text-emerald-300" : "text-amber-300"}>
                      {d.is_active_scan_allowed ? "verified" : d.verification?.status ?? "pending"}
                    </span>
                    {d.verification?.verified_at && ` · Verified: ${d.verification.verified_at}`}
                    {!d.verification?.verified_at && d.verification?.last_checked_at && ` · Last checked: ${d.verification.last_checked_at}`}
                  </p>
                  {d.verification?.failure_reason && !d.is_active_scan_allowed && (
                    <p className="mt-0.5 text-red-300">{d.verification.failure_reason}</p>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onVerify(d.id)}
                    className="rounded border border-slate-700 px-3 py-1.5 text-slate-200 hover:bg-slate-800"
                  >
                    Verify DNS TXT
                  </button>
                  <button
                    type="button"
                    disabled={runningDomainId !== null}
                    onClick={() => onDiscover(d.id)}
                    className="rounded bg-cyan-700 px-3 py-1.5 font-medium text-white hover:bg-cyan-600 disabled:opacity-50"
                  >
                    {runningDomainId === d.id ? "Running..." : "Run Discovery"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setRegenTarget(d)}
                    className="rounded border border-amber-800 bg-amber-950/30 px-3 py-1.5 text-amber-300 hover:bg-amber-900/40"
                  >
                    Regenerate Verification Token
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDeleteTarget(d);
                      setDeleteConfirmText("");
                    }}
                    className="rounded border border-red-900 bg-red-950/30 px-3 py-1.5 text-red-300 hover:bg-red-900/40"
                  >
                    Delete Domain
                  </button>
                </div>
              </div>
              {d.verification && !d.is_active_scan_allowed && (
                <div className="mt-3 space-y-1.5 rounded border border-slate-800 bg-slate-950 p-3 text-[11px] text-slate-300">
                  <p className="text-slate-400">
                    Publish this TXT record in your DNS provider (e.g. Hostinger: use <span className="font-mono text-slate-200">_surfaceshift-verify</span> as the Host/Name):
                  </p>
                  <p className="font-mono">
                    <span className="text-slate-500">Record type:</span> TXT
                  </p>
                  <p className="font-mono">
                    <span className="text-slate-500">Host:</span> _surfaceshift-verify <span className="text-slate-500">({d.verification.record_name})</span>
                  </p>
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span className="text-slate-500">Value:</span>
                    <code className="break-all rounded bg-slate-900 px-2 py-0.5 text-sky-300">
                      {d.verification.challenge_token}
                    </code>
                    <button
                      type="button"
                      onClick={() => onCopyValue(d.id, d.verification!.challenge_token)}
                      className="rounded border border-slate-700 px-2 py-0.5 font-sans text-[10px] text-slate-200 hover:bg-slate-800"
                    >
                      {copiedId === d.id ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {regenTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-5 text-xs text-slate-300">
            <h3 className="text-sm font-semibold text-white">Regenerate Verification Token</h3>
            <p className="mt-2 text-slate-400">
              Generate a new DNS TXT verification token for <span className="font-mono text-slate-100">{regenTarget.root_domain}</span>?
              The previous token will be immediately invalidated and active assessments will be disabled until you replace the TXT record at your DNS provider and re-verify.
              Existing assets, scans, snapshots, and observations will be preserved.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRegenTarget(null)}
                className="rounded border border-slate-700 px-3 py-1.5 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onConfirmRegenerate}
                className="rounded bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-500"
              >
                Regenerate Token
              </button>
            </div>
          </div>
        </div>
      )}

      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-xl border border-red-900/70 bg-slate-900 p-5 text-xs text-slate-300">
            <h3 className="text-sm font-semibold text-red-300">Delete Domain Permanently</h3>
            <p className="mt-2 text-slate-400">
              This action is irreversible. Deleting <span className="font-mono text-slate-100">{deleteTarget.root_domain}</span> will permanently remove its registration, ownership verification records, discovered assets, DNS records, scans, snapshots, HTTP/TLS observations, findings, and evidence. Other domains will not be affected.
            </p>
            <label className="mt-3 block text-slate-400">
              Type <span className="font-mono text-slate-100">{deleteTarget.root_domain}</span> to confirm:
            </label>
            <input
              type="text"
              value={deleteConfirmText}
              onChange={(e) => setDeleteConfirmText(e.target.value)}
              placeholder={deleteTarget.root_domain}
              className="mt-1.5 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-slate-100"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setDeleteTarget(null);
                  setDeleteConfirmText("");
                }}
                className="rounded border border-slate-700 px-3 py-1.5 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleteConfirmText.trim().toLowerCase() !== deleteTarget.root_domain.toLowerCase()}
                onClick={onConfirmDelete}
                className="rounded bg-red-600 px-3 py-1.5 font-medium text-white hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Delete Permanently
              </button>
            </div>
          </div>
        </div>
      )}

      {jobs.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/50">
          <div className="border-b border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-300">
            Scan Activity (Background Jobs)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-500">
                <tr>
                  <th className="px-4 py-2">Job</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2">Domain</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Progress</th>
                  <th className="px-4 py-2">Started / Finished</th>
                  <th className="px-4 py-2">Error</th>
                  <th className="px-4 py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-slate-300">
                {jobs.map((j) => (
                  <tr key={j.id}>
                    <td className="px-4 py-2 font-mono">#{j.id}</td>
                    <td className="px-4 py-2">{j.job_type}</td>
                    <td className="px-4 py-2 font-mono">{j.hostname ?? j.root_domain}</td>
                    <td className="px-4 py-2 capitalize">{j.status}</td>
                    <td className="px-4 py-2 font-mono">
                      {j.progress_current}/{j.progress_total}
                    </td>
                    <td className="px-4 py-2 text-[11px] text-slate-400">
                      {j.started_at ?? "queued"}
                      {j.finished_at ? ` → ${j.finished_at}` : ""}
                    </td>
                    <td className="px-4 py-2 text-[11px] text-amber-300">{j.error_summary ?? "—"}</td>
                    <td className="px-4 py-2">
                      <div className="flex gap-1.5">
                        {(j.status === "queued" || j.status === "running") && (
                          <button
                            type="button"
                            onClick={() => api.cancelJob(j.id).then(reload).catch((e) => setError(e instanceof Error ? e.message : "Cancel failed"))}
                            className="rounded border border-slate-700 px-2 py-0.5 text-[10px] hover:bg-slate-800"
                          >
                            Cancel
                          </button>
                        )}
                        {(j.status === "failed" || j.status === "partial" || j.status === "cancelled") && (
                          <button
                            type="button"
                            onClick={() => api.retryJob(j.id).then(reload).catch((e) => setError(e instanceof Error ? e.message : "Retry failed"))}
                            className="rounded border border-sky-800 px-2 py-0.5 text-[10px] text-sky-300 hover:bg-sky-900/40"
                          >
                            Retry
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {scans.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/50">
          <div className="border-b border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-300">Scan History</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-500">
                <tr>
                  <th className="px-4 py-2">ID</th>
                  <th className="px-4 py-2">Domain</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Error</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-slate-300">
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="px-4 py-2 font-mono">#{s.id}</td>
                    <td className="px-4 py-2">{s.root_domain}</td>
                    <td className="px-4 py-2">{s.status}</td>
                    <td className="px-4 py-2 text-slate-400">{s.error_summary ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

function SchedulesPage() {
  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [schedules, setSchedules] = useState<MonitoringScheduleItem[]>([]);
  const [domainId, setDomainId] = useState<number | null>(null);
  const [scheduleType, setScheduleType] = useState("dns_discovery");
  const [cadence, setCadence] = useState<"every_6h" | "every_12h" | "daily" | "weekly" | "custom">("daily");
  const [customMinutes, setCustomMinutes] = useState("60");
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    const [d, s] = await Promise.all([api.getDomains(), api.getSchedules()]);
    setDomains(d);
    setSchedules(s);
    if (d.length > 0 && domainId === null) setDomainId(d[0].id);
  };

  useEffect(() => {
    loadData().catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load schedules."));
  }, []);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!domainId) return;
    setError(null);
    try {
      await api.createSchedule({
        domain_id: domainId,
        schedule_type: scheduleType,
        cadence,
        custom_interval_minutes: cadence === "custom" ? Number(customMinutes) : undefined,
      });
      await loadData();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create schedule.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Monitoring Schedules</h2>
        <p className="text-xs text-slate-400">
          Local UTC schedules dispatched automatically by the background worker (no external schedulers required).
        </p>
      </div>
      {error && <ErrorBanner message={error} />}

      <form onSubmit={onCreate} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs">
        <select
          value={domainId ?? ""}
          onChange={(e) => setDomainId(Number(e.target.value))}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        >
          {domains.length === 0 && <option value="">No domains registered</option>}
          {domains.map((d) => (
            <option key={d.id} value={d.id}>
              {d.root_domain} ({d.is_active_scan_allowed ? "verified" : "unverified"})
            </option>
          ))}
        </select>
        <select
          value={scheduleType}
          onChange={(e) => setScheduleType(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        >
          <option value="dns_discovery">DNS Discovery</option>
          <option value="ct_discovery">CT Discovery</option>
          <option value="http_assessment">HTTP/HTTPS Assessment (verified only)</option>
          <option value="tls_monitoring">TLS Monitoring (verified only)</option>
          <option value="drift_comparison">Drift Comparison</option>
        </select>
        <select
          value={cadence}
          onChange={(e) => setCadence(e.target.value as "every_6h" | "every_12h" | "daily" | "weekly" | "custom")}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        >
          <option value="every_6h">Every 6 hours</option>
          <option value="every_12h">Every 12 hours</option>
          <option value="daily">Daily</option>
          <option value="weekly">Weekly</option>
          <option value="custom">Custom interval (min)</option>
        </select>
        {cadence === "custom" && (
          <input
            type="number"
            min={15}
            max={43200}
            value={customMinutes}
            onChange={(e) => setCustomMinutes(e.target.value)}
            className="w-24 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
          />
        )}
        <button
          type="submit"
          disabled={!domainId}
          className="rounded bg-sky-600 px-3 py-1.5 font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          Create Schedule
        </button>
      </form>

      {schedules.length === 0 ? (
        <EmptyState
          title="No monitoring schedules configured"
          message="Create a schedule above to run periodic discovery, active assessments (for verified domains), or drift comparisons."
        />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2">Domain</th>
                <th className="px-4 py-2">Type</th>
                <th className="px-4 py-2">Cadence</th>
                <th className="px-4 py-2">State</th>
                <th className="px-4 py-2">Next Run (UTC)</th>
                <th className="px-4 py-2">Last Run</th>
                <th className="px-4 py-2">Last Success</th>
                <th className="px-4 py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {schedules.map((s) => (
                <tr key={s.id}>
                  <td className="px-4 py-2 font-mono">{s.root_domain}</td>
                  <td className="px-4 py-2">{s.schedule_type}</td>
                  <td className="px-4 py-2">{s.cadence === "custom" ? `${s.interval_minutes}m` : s.cadence}</td>
                  <td className="px-4 py-2">{s.enabled ? "Active" : "Paused"}</td>
                  <td className="px-4 py-2 text-[11px] text-slate-400">{s.next_run_at}</td>
                  <td className="px-4 py-2 text-[11px] text-slate-400">{s.last_run_at ?? "—"}</td>
                  <td className="px-4 py-2 text-[11px] text-slate-400">{s.last_success_at ?? "—"}</td>
                  <td className="px-4 py-2">
                    <div className="flex gap-1.5">
                      {s.enabled ? (
                        <button
                          type="button"
                          onClick={() => api.pauseSchedule(s.id).then(loadData).catch((e) => setError(String(e)))}
                          className="rounded border border-slate-700 px-2 py-0.5 text-[10px] hover:bg-slate-800"
                        >
                          Pause
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => api.resumeSchedule(s.id).then(loadData).catch((e) => setError(String(e)))}
                          className="rounded border border-emerald-800 px-2 py-0.5 text-[10px] text-emerald-300 hover:bg-emerald-900/40"
                        >
                          Resume
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => api.deleteSchedule(s.id).then(loadData).catch((e) => setError(String(e)))}
                        className="rounded border border-red-900 px-2 py-0.5 text-[10px] text-red-300 hover:bg-red-900/40"
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function NotificationsPage() {
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [prefs, setPrefs] = useState<AlertPreferenceItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    const [list, p, u] = await Promise.all([
      api.getNotifications(),
      api.getAlertPreferences(),
      api.getUnreadCount(),
    ]);
    setItems(list);
    setPrefs(p);
    setUnreadCount(u.unread_count);
  };

  useEffect(() => {
    loadAll().catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load alerts."));
  }, []);

  const togglePref = async (pref: AlertPreferenceItem) => {
    try {
      await api.updateAlertPreference({ ...pref, enabled: !pref.enabled });
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update preference.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Notification Centre</h2>
          <p className="text-xs text-slate-400">Unread alerts: {unreadCount}</p>
        </div>
        {unreadCount > 0 && (
          <button
            type="button"
            onClick={() => api.markAllNotificationsRead().then(loadAll).catch((e) => setError(String(e)))}
            className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            Mark All Read
          </button>
        )}
      </div>

      {error && <ErrorBanner message={error} />}

      {items.length === 0 ? (
        <EmptyState title="No alerts recorded" message="Alerts appear here when new assets, drift, expiring certificates, or ownership resets occur." />
      ) : (
        <ul className="space-y-2 text-xs">
          {items.map((n) => (
            <li
              key={n.id}
              className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3 ${
                n.is_read ? "border-slate-800 bg-slate-900/40 text-slate-400" : "border-sky-900/70 bg-slate-900/80 text-slate-200"
              }`}
            >
              <div>
                <p className="font-medium">
                  <span className="mr-2 rounded border border-slate-700 px-1.5 py-0.5 text-[10px] uppercase">{n.severity}</span>
                  {n.title}
                </p>
                <p className="mt-0.5 text-slate-400">{n.message}</p>
                <p className="mt-0.5 text-[10px] text-slate-500">{n.created_at}</p>
              </div>
              <div className="flex gap-2">
                {n.target_link && (
                  <Link to={n.target_link} className="rounded border border-sky-800 px-2.5 py-1 text-sky-300 hover:bg-sky-900/40">
                    Inspect
                  </Link>
                )}
                {!n.is_read && (
                  <button
                    type="button"
                    onClick={() => api.markNotificationRead(n.id).then(loadAll).catch((e) => setError(String(e)))}
                    className="rounded border border-slate-700 px-2.5 py-1 hover:bg-slate-800"
                  >
                    Mark Read
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Alert Preferences</h3>
        <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4 text-xs">
          {prefs.map((pref) => (
            <button
              key={pref.event_type}
              type="button"
              onClick={() => togglePref(pref)}
              className={`rounded border px-3 py-2 text-left ${
                pref.enabled ? "border-emerald-900 bg-emerald-950/30 text-emerald-300" : "border-slate-800 bg-slate-950 text-slate-500"
              }`}
            >
              <span className="font-mono">{pref.event_type}</span>
              <span className="block text-[10px]">{pref.enabled ? "Enabled" : "Disabled"}</span>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

function SettingsPage() {
  const [data, setData] = useState<BackupListResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [restoreTarget, setRestoreTarget] = useState<string | null>(null);

  const loadBackups = async () => {
    const res = await api.getBackups();
    setData(res);
  };

  useEffect(() => {
    loadBackups().catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load backups."));
  }, []);

  const onBackup = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const created = await api.createBackup();
      setMessage(`Backup created: ${created.filename} (${created.size_bytes} bytes).`);
      await loadBackups();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Backup failed.");
    } finally {
      setBusy(false);
    }
  };

  const onConfirmRestore = async () => {
    if (!restoreTarget) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api.restoreBackup(restoreTarget);
      setMessage(`Restored from ${res.restored_from}. Safety backup saved as ${res.safety_backup}.`);
      setRestoreTarget(null);
      await loadBackups();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Restore failed.");
    } finally {
      setBusy(false);
    }
  };

  const lastBackup = data?.backups[0] ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Settings — Backup &amp; Recovery</h2>
          <p className="text-xs text-slate-400">
            Local-only SQLite online backups. Data is never uploaded to an external service.
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={onBackup}
          className="rounded bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
        >
          {busy ? "Working..." : "Create Backup Now"}
        </button>
      </div>

      {error && <ErrorBanner message={error} />}
      {message && (
        <div className="rounded-lg border border-emerald-900/60 bg-emerald-950/30 p-3 text-xs text-emerald-200">
          {message}
        </div>
      )}

      {data && (
        <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">Last Backup</p>
            <p className="mt-1 font-mono text-slate-200">{lastBackup ? lastBackup.created_at : "None"}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">Backup Location</p>
            <p className="mt-1 break-all font-mono text-[11px] text-slate-300">{data.backup_directory}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-[10px] uppercase tracking-wider text-slate-500">Last Size / Schema</p>
            <p className="mt-1 font-mono text-slate-200">
              {lastBackup ? `${lastBackup.size_bytes} bytes · ${lastBackup.schema_revision ?? "unknown"}` : "—"}
            </p>
          </div>
        </div>
      )}

      {!data || data.backups.length === 0 ? (
        <EmptyState title="No local backups yet" message="Click Create Backup Now to create a consistent SQLite snapshot." />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2">Filename</th>
                <th className="px-4 py-2">Created</th>
                <th className="px-4 py-2">Size</th>
                <th className="px-4 py-2">Schema</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {data.backups.map((b) => (
                <tr key={b.filename}>
                  <td className="px-4 py-2 font-mono">{b.filename}</td>
                  <td className="px-4 py-2 text-[11px] text-slate-400">{b.created_at}</td>
                  <td className="px-4 py-2 font-mono">{b.size_bytes} B</td>
                  <td className="px-4 py-2 font-mono text-[11px]">{b.schema_revision ?? "—"}</td>
                  <td className="px-4 py-2">{b.valid ? "Valid" : `Invalid: ${b.error ?? ""}`}</td>
                  <td className="px-4 py-2">
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          api
                            .validateBackup(b.filename)
                            .then((r) => setMessage(`${r.filename}: ${r.valid ? "Integrity OK" : r.error}`))
                            .catch((e) => setError(String(e)))
                        }
                        className="rounded border border-slate-700 px-2 py-0.5 text-[10px] hover:bg-slate-800"
                      >
                        Validate
                      </button>
                      <button
                        type="button"
                        disabled={!b.valid || busy}
                        onClick={() => setRestoreTarget(b.filename)}
                        className="rounded border border-amber-800 px-2 py-0.5 text-[10px] text-amber-300 hover:bg-amber-900/40 disabled:opacity-40"
                      >
                        Restore
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {restoreTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-xl border border-amber-900/70 bg-slate-900 p-5 text-xs text-slate-300">
            <h3 className="text-sm font-semibold text-amber-300">Confirm Database Restore</h3>
            <p className="mt-2 text-slate-400">
              Restore the live database from <span className="font-mono text-slate-100">{restoreTarget}</span>?
              An automatic pre-restore safety backup of the current database will be created first.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRestoreTarget(null)}
                className="rounded border border-slate-700 px-3 py-1.5 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onConfirmRestore}
                className="rounded bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-500"
              >
                Restore Now
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AuditLogPage() {
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [search, setSearch] = useState("");
  const [resultFilter, setResultFilter] = useState("all");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getAuditEvents({ result: resultFilter, q: search })
      .then(setEvents)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Failed to load audit log."));
  }, [resultFilter, search]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Immutable Audit Log</h2>
          <p className="text-xs text-slate-400">Append-only operational history with sensitive-data redaction.</p>
        </div>
        <div className="flex gap-2 text-xs">
          <a href={api.getAuditExportUrl("json")} download className="rounded border border-slate-700 px-3 py-1.5 text-sky-400 hover:bg-slate-800">
            Export JSON
          </a>
          <a href={api.getAuditExportUrl("csv")} download className="rounded border border-slate-700 px-3 py-1.5 text-sky-400 hover:bg-slate-800">
            Export CSV
          </a>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}

      <div className="flex flex-wrap gap-2 text-xs">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search events..."
          className="min-w-[220px] flex-1 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 placeholder:text-slate-500"
        />
        <select
          value={resultFilter}
          onChange={(e) => setResultFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
        >
          <option value="all">All results</option>
          <option value="success">Success</option>
          <option value="denied">Denied</option>
          <option value="failed">Failed</option>
        </select>
      </div>

      {events.length === 0 ? (
        <EmptyState title="No audit events recorded" message="Domain deletions, verification resets, scope changes, and other key operations appear here." />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2">Timestamp</th>
                <th className="px-4 py-2">Event</th>
                <th className="px-4 py-2">Actor</th>
                <th className="px-4 py-2">Object</th>
                <th className="px-4 py-2">Result</th>
                <th className="px-4 py-2">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td className="px-4 py-2 text-[11px] text-slate-400">{ev.created_at}</td>
                  <td className="px-4 py-2 font-mono text-sky-400">{ev.event_type}</td>
                  <td className="px-4 py-2">{ev.actor}</td>
                  <td className="px-4 py-2 font-mono">{ev.object_id ?? "—"}</td>
                  <td className="px-4 py-2 capitalize">{ev.result}</td>
                  <td className="px-4 py-2">{ev.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ReportsPage() {
  const [domains, setDomains] = useState<DomainItem[]>([]);
  const [domainId, setDomainId] = useState<number | undefined>(undefined);
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");

  useEffect(() => {
    api.getDomains().then(setDomains).catch(() => setDomains([]));
  }, []);

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-slate-100">Reports</h2>
      <p className="text-xs text-slate-400">
        Export actual stored executive summaries, domain overview, assets, DNS, HTTP/TLS, findings, investigations, drift, and limitations.
      </p>
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-xs">
        <select
          value={domainId ?? ""}
          onChange={(e) => setDomainId(e.target.value ? Number(e.target.value) : undefined)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        >
          <option value="">All domains</option>
          {domains.map((d) => (
            <option key={d.id} value={d.id}>
              {d.root_domain}
            </option>
          ))}
        </select>
        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        />
        <input
          type="date"
          value={dateTo}
          onChange={(e) => setDateTo(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-200"
        />
        {(["pdf", "json", "csv"] as const).map((fmt) => (
          <a
            key={fmt}
            href={api.getReportUrl(fmt, domainId, dateFrom || undefined, dateTo || undefined)}
            download
            className="rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-medium uppercase text-sky-400 hover:bg-slate-800"
          >
            Download {fmt}
          </a>
        ))}
      </div>
    </div>
  );
}

export function AppContent() {
  return (
    <ToastProvider>
      <AppShell>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/assets/:domainId/:hostname" element={<AssetDetailPage />} />
          <Route path="/graph" element={<GraphPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/investigations" element={<InvestigationsPage />} />
          <Route path="/investigations/:investigationId" element={<InvestigationDetailPage />} />
          <Route path="/drift" element={<DriftPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/schedules" element={<SchedulesPage />} />
          <Route path="/notifications" element={<NotificationsPage />} />
          <Route path="/audit" element={<AuditLogPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Routes>
      </AppShell>
    </ToastProvider>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppContent />
    </BrowserRouter>
  );
}
