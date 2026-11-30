import React, { useMemo, useState } from 'react';
import { Check, Eye, Filter, Search, ShieldOff } from 'lucide-react';
import { Badge, fmtTime } from '../components/Badge';
import { JsonModal } from '../components/JsonModal';
import type { AlertRecord } from '../types';

interface Props {
  alerts: AlertRecord[];
  onUpdateStatus: (alertId: string, status: AlertRecord['status']) => void;
  onSelectIncident: (incidentId: string) => void;
}

export const ThreatsPage: React.FC<Props> = ({ alerts, onUpdateStatus, onSelectIncident }) => {
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [inspectAlert, setInspectAlert] = useState<AlertRecord | null>(null);

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (sevFilter !== 'all' && a.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && a.status !== statusFilter) return false;
      if (query) {
        const q = query.toLowerCase();
        return (
          a.title.toLowerCase().includes(q) ||
          a.rule_id.toLowerCase().includes(q) ||
          a.host.toLowerCase().includes(q) ||
          (a.source_ip || '').toLowerCase().includes(q) ||
          (a.mitre_technique || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [alerts, sevFilter, statusFilter, query]);

  const counts = useMemo(
    () => ({
      open: alerts.filter((a) => a.status === 'open').length,
      ack: alerts.filter((a) => a.status === 'acknowledged').length,
      fp: alerts.filter((a) => a.status === 'false_positive').length,
    }),
    [alerts]
  );

  return (
    <div className="space-y-4">
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="t-muted flex items-center gap-2 text-xs">
            <Filter className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
            <span>Triage Filters</span>
          </div>
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="soc-input rounded-lg px-2.5 py-1.5 text-xs"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="soc-input rounded-lg px-2.5 py-1.5 text-xs"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open ({counts.open})</option>
            <option value="acknowledged">Acknowledged ({counts.ack})</option>
            <option value="false_positive">False Positive ({counts.fp})</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>

        <div className="relative">
          <Search className="t-muted absolute left-3 top-2 h-3.5 w-3.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter rule, host, IP, MITRE..."
            className="soc-input w-72 rounded-lg py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      <div className="soc-card overflow-hidden rounded-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Rule / Detection</th>
                <th className="px-4 py-3">Host &amp; Source IP</th>
                <th className="px-4 py-3">MITRE</th>
                <th className="px-4 py-3">Hits</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Last Seen</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {filtered.map((a) => (
                <tr key={a.alert_id} className="soc-row-hover transition">
                  <td className="px-4 py-3 whitespace-nowrap">
                    <Badge label={a.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="t-accent font-mono text-[11px] font-semibold">
                        {a.rule_id}
                      </span>
                      {a.matched_iocs.length > 0 && (
                        <span className="rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                          IOC MATCH
                        </span>
                      )}
                    </div>
                    <div className="t-primary mt-0.5 font-medium">{a.title}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px]">
                    <div className="t-primary">{a.host}</div>
                    <div className="t-muted">{a.source_ip || 'local'}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-violet-600 dark:text-violet-300">
                    {a.mitre_technique || '—'}
                  </td>
                  <td className="t-primary tabular-nums px-4 py-3 font-mono">{a.hit_count}</td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <Badge label={a.status} />
                  </td>
                  <td className="t-muted px-4 py-3 font-mono text-[11px] whitespace-nowrap">
                    {fmtTime(a.last_seen)}
                  </td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      {a.incident_id && (
                        <button
                          onClick={() => onSelectIncident(a.incident_id!)}
                          className="t-accent rounded border border-blue-500/30 bg-blue-500/10 px-2 py-1 font-mono text-[10px] font-semibold hover:bg-blue-500/20"
                        >
                          {a.incident_id}
                        </button>
                      )}
                      <button
                        onClick={() => setInspectAlert(a)}
                        title="Inspect JSON"
                        className="soc-subcard soc-row-hover t-secondary rounded p-1"
                      >
                        <Eye className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => onUpdateStatus(a.alert_id, 'acknowledged')}
                        title="Acknowledge"
                        className="soc-subcard soc-row-hover rounded p-1 text-emerald-600 dark:text-emerald-400"
                      >
                        <Check className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => onUpdateStatus(a.alert_id, 'false_positive')}
                        title="Mark False Positive"
                        className="soc-subcard soc-row-hover rounded p-1 text-amber-600 dark:text-amber-400"
                      >
                        <ShieldOff className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="t-muted py-12 text-center text-xs">
                    No matching detection alerts.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {inspectAlert && (
        <JsonModal
          title={`Alert Telemetry Detail · ${inspectAlert.rule_id}`}
          subtitle={`${inspectAlert.alert_id} · Incident ${inspectAlert.incident_id || 'Unassigned'}`}
          payload={inspectAlert}
          onClose={() => setInspectAlert(null)}
        />
      )}
    </div>
  );
};
