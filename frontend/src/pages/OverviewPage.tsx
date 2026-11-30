import React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  Database,
  Play,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { Badge } from '../components/Badge';
import {
  RiskGauge,
  SeverityDonut,
  TelemetryTimelineChart,
  ThreatTopologyGraph,
} from '../components/Charts';
import { StatCard } from '../components/StatCard';
import type {
  AlertRecord,
  AssetRecord,
  HostMetrics,
  IncidentRecord,
  MitreCoverageResponse,
  NavTab,
  OverviewData,
  SecurityEvent,
  ValidationMetrics,
} from '../types';

interface Props {
  overview: OverviewData | null;
  hostMetrics: HostMetrics | null;
  events: SecurityEvent[];
  alerts: AlertRecord[];
  incidents: IncidentRecord[];
  assets: AssetRecord[];
  mitre: MitreCoverageResponse | null;
  valMetrics: ValidationMetrics | null;
  onOpenSimDrawer: () => void;
  onSelectIncident: (incId: string) => void;
  onNavigate: (tab: NavTab) => void;
}

export const OverviewPage: React.FC<Props> = ({
  overview,
  hostMetrics,
  events,
  alerts,
  incidents,
  assets,
  mitre,
  valMetrics,
  onOpenSimDrawer,
  onSelectIncident,
  onNavigate,
}) => {
  const k = overview?.kpis;
  const sev = overview?.alert_severity_distribution ?? {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  const meanRisk = k?.mean_risk_score ?? 0;
  const postureLabel =
    meanRisk >= 75 ? 'CRITICAL EXPOSURE' : meanRisk >= 45 ? 'ELEVATED MONITORING' : 'NOMINAL POSTURE';
  const postureColor =
    meanRisk >= 75
      ? 'text-rose-700 border-rose-200 bg-rose-50 dark:text-rose-300 dark:border-rose-500/40 dark:bg-rose-500/12'
      : meanRisk >= 45
        ? 'text-amber-800 border-amber-200 bg-amber-50 dark:text-amber-300 dark:border-amber-500/40 dark:bg-amber-500/12'
        : 'text-emerald-700 border-emerald-200 bg-emerald-50 dark:text-emerald-300 dark:border-emerald-500/40 dark:bg-emerald-500/12';

  const evSpark = [4, 7, 5, 11, 16, Math.max(4, k?.total_events ?? 8)];
  const alSpark = [1, 2, 1, 4, 6, Math.max(1, k?.active_alerts ?? 2)];
  const incSpark = [0, 1, 1, 2, 3, Math.max(1, k?.open_incidents ?? 1)];
  const astSpark = [3, 4, 4, 4, 5, Math.max(4, k?.monitored_assets ?? 4)];

  return (
    <div className="space-y-5">
      {/* Slim Executive Posture Strip */}
      <div className="soc-card rounded-xl p-5">
        <div className="flex flex-col justify-between gap-5 lg:flex-row lg:items-center">
          <div className="flex items-center gap-5">
            <RiskGauge score={meanRisk} label="Risk Index" />
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="t-muted text-[11px] font-semibold uppercase tracking-wider">
                  Security Operations Posture
                </span>
                <span className={`rounded-md border px-2 py-0.5 text-[10px] font-bold tracking-wider ${postureColor}`}>
                  {postureLabel}
                </span>
              </div>
              <h2 className="t-primary text-lg font-semibold">
                SentinelX Threat &amp; Detection Telemetry
              </h2>
              <div className="t-muted flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                <span>
                  MITRE Coverage:{' '}
                  <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                    {mitre?.coverage_percent ?? 0}%
                  </strong>
                </span>
                <span>
                  Median Latency:{' '}
                  <strong className="t-accent font-mono">
                    {valMetrics?.median_detection_latency_ms ?? 0.2} ms
                  </strong>
                </span>
                <span>
                  Pending Approvals:{' '}
                  <strong className="font-mono text-amber-600 dark:text-amber-300">
                    {k?.pending_approvals ?? 0}
                  </strong>
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={onOpenSimDrawer}
              className="soc-subcard soc-row-hover t-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition"
            >
              <Play className="h-3.5 w-3.5 text-indigo-500" />
              Lab Simulation Studio
            </button>
            <button
              onClick={() => onNavigate('incidents')}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition"
            >
              Investigate Queue
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* 4 Sparkline KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Telemetry Volume"
          value={k?.total_events ?? 0}
          subtitle={`${overview?.events_by_source.length ?? 0} active log pipelines`}
          icon={Activity}
          sparkData={evSpark}
          sparkColor="#6366f1"
          onClick={() => onNavigate('network')}
        />
        <StatCard
          label="Active Detections"
          value={k?.active_alerts ?? 0}
          subtitle={`${sev.critical} critical · ${sev.high} high severity`}
          icon={AlertTriangle}
          accentClass="text-amber-600 dark:text-amber-400"
          iconBgClass="bg-amber-50 border-amber-200 dark:bg-amber-500/12 dark:border-amber-500/25"
          sparkData={alSpark}
          sparkColor="#f59e0b"
          onClick={() => onNavigate('threats')}
        />
        <StatCard
          label="Open Incidents"
          value={k?.open_incidents ?? 0}
          subtitle={`${k?.total_incidents ?? 0} total · ${k?.preserved_evidence ?? 0} DFIR bundles`}
          icon={ShieldAlert}
          accentClass="text-rose-600 dark:text-rose-400"
          iconBgClass="bg-rose-50 border-rose-200 dark:bg-rose-500/12 dark:border-rose-500/25"
          sparkData={incSpark}
          sparkColor="#f43f5e"
          onClick={() => onNavigate('incidents')}
        />
        <StatCard
          label="Monitored Assets"
          value={k?.monitored_assets ?? 0}
          subtitle={`${k?.isolated_assets ?? 0} isolated · ${k?.active_iocs ?? 0} threat IOCs`}
          icon={Server}
          accentClass="text-emerald-600 dark:text-emerald-400"
          iconBgClass="bg-emerald-50 border-emerald-200 dark:bg-emerald-500/12 dark:border-emerald-500/25"
          sparkData={astSpark}
          sparkColor="#10b981"
          onClick={() => onNavigate('endpoints')}
        />
      </div>

      {/* Row 1: Time-Series Area Chart + Interactive Severity Donut */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="soc-card rounded-xl p-5 lg:col-span-2">
          <div className="mb-2 flex items-center justify-between">
            <div>
              <h3 className="t-primary text-sm font-semibold">
                Telemetry Ingestion &amp; Detection Velocity
              </h3>
              <p className="t-muted text-[11px]">
                Real-time normalized events vs. Sigma rule alert hits across time buckets
              </p>
            </div>
            <button
              onClick={() => onNavigate('network')}
              className="t-accent text-[11px] font-medium hover:underline"
            >
              Explore Logs →
            </button>
          </div>
          <TelemetryTimelineChart events={events} alerts={alerts} />
        </div>

        <div className="soc-card rounded-xl p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="t-primary text-sm font-semibold">Severity Distribution</h3>
              <p className="t-muted text-[11px]">Hover slices to inspect volume</p>
            </div>
            <button
              onClick={() => onNavigate('threats')}
              className="t-accent text-[11px] font-medium hover:underline"
            >
              Triage →
            </button>
          </div>
          <SeverityDonut distribution={sev} />
        </div>
      </div>

      {/* Row 2: Attack Path Topology Graph + Sensor Health & Source Pipeline */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="soc-card rounded-xl p-5 lg:col-span-2">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="t-primary text-sm font-semibold">
                Live Attack Path &amp; Asset Correlation Graph
              </h3>
              <p className="t-muted text-[11px]">
                Hover nodes to trace Source → Sigma Rule → Target Asset · Click any node to open case
              </p>
            </div>
            <button
              onClick={() => onNavigate('timeline')}
              className="t-accent text-[11px] font-medium hover:underline"
            >
              Kill-Chain Timeline →
            </button>
          </div>
          <ThreatTopologyGraph
            incidents={incidents}
            alerts={alerts}
            assets={assets}
            onSelectIncident={onSelectIncident}
          />
        </div>

        <div className="soc-card flex flex-col justify-between rounded-xl p-5">
          <div>
            <div className="mb-3 flex items-center justify-between">
              <h3 className="t-primary flex items-center gap-2 text-sm font-semibold">
                <Cpu className="h-4 w-4 text-emerald-500" />
                Sensor Node &amp; Pipelines
              </h3>
              <span className="font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                {hostMetrics?.hostname || 'fedora-soc-host'}
              </span>
            </div>

            {hostMetrics && (
              <div className="soc-subcard mb-4 grid grid-cols-3 gap-2 rounded-lg p-2.5 text-center text-[11px]">
                <div>
                  <div className="t-muted">CPU</div>
                  <div className="t-accent tabular-nums font-mono font-semibold">
                    {hostMetrics.cpu_percent}%
                  </div>
                </div>
                <div>
                  <div className="t-muted">Memory</div>
                  <div className="t-primary tabular-nums font-mono font-semibold">
                    {hostMetrics.memory_percent}%
                  </div>
                </div>
                <div>
                  <div className="t-muted">Disk Free</div>
                  <div className="tabular-nums font-mono font-semibold text-amber-600 dark:text-amber-300">
                    {hostMetrics.disk_free_gb} GB
                  </div>
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              <div className="t-muted flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider">
                <Database className="h-3 w-3" /> Log Sources
              </div>
              {overview?.events_by_source.length ? (
                overview.events_by_source.slice(0, 4).map((s) => {
                  const maxVal = Math.max(...overview.events_by_source.map((x) => x.count), 1);
                  const pct = Math.round((s.count / maxVal) * 100);
                  return (
                    <div key={s.source} className="space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="t-primary font-mono uppercase">{s.source}</span>
                        <span className="t-accent tabular-nums font-mono font-semibold">
                          {s.count}
                        </span>
                      </div>
                      <div
                        className="h-1.5 w-full overflow-hidden rounded-full"
                        style={{ backgroundColor: 'var(--chart-track)' }}
                      >
                        <div
                          className="h-full rounded-full bg-indigo-500"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              ) : (
                <p className="t-muted py-3 text-xs">No active pipelines yet.</p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Priority Incidents Table */}
      <div className="soc-card overflow-hidden rounded-xl">
        <div
          className="flex items-center justify-between px-5 py-3.5"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <h3 className="t-primary text-sm font-semibold">Priority Incident Queue</h3>
          <button
            onClick={() => onNavigate('incidents')}
            className="t-accent text-xs font-medium hover:underline"
          >
            Open Investigation Workbench →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-5 py-3">Incident ID</th>
                <th className="px-4 py-3">Summary</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Target Hosts</th>
                <th className="px-4 py-3">ATT&amp;CK</th>
                <th className="px-5 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {incidents.slice(0, 8).map((inc) => (
                <tr
                  key={inc.incident_id}
                  onClick={() => onSelectIncident(inc.incident_id)}
                  className="soc-row-hover cursor-pointer transition"
                >
                  <td className="t-accent px-5 py-3 font-mono font-semibold whitespace-nowrap">
                    {inc.incident_id}
                  </td>
                  <td className="t-primary px-4 py-3 font-medium">
                    <span>{inc.title}</span>
                    {inc.is_multi_stage && (
                      <span className="ml-2 rounded border border-indigo-500/30 bg-indigo-500/12 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:text-indigo-300">
                        MULTI-STAGE
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <Badge label={inc.severity} />
                  </td>
                  <td className="t-primary tabular-nums px-4 py-3 font-mono font-bold">
                    {inc.risk_score}
                  </td>
                  <td className="t-secondary px-4 py-3 font-mono">
                    {inc.affected_hosts.join(', ')}
                  </td>
                  <td className="t-muted px-4 py-3 font-mono">
                    {inc.mitre_techniques.join(', ') || '—'}
                  </td>
                  <td className="px-5 py-3">
                    <Badge label={inc.status} />
                  </td>
                </tr>
              ))}
              {incidents.length === 0 && (
                <tr>
                  <td colSpan={7} className="t-muted py-10 text-center text-xs">
                    No active incidents. Open <strong>Lab Simulation Studio</strong> to replay scenarios or collect host telemetry.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
