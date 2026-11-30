import React, { useMemo, useState } from 'react';
import { Clock, GitBranch } from 'lucide-react';
import { Badge, fmtTime } from '../components/Badge';
import type { IncidentRecord } from '../types';

interface Props {
  incidents: IncidentRecord[];
  onSelectIncident: (incidentId: string) => void;
}

export const TimelinePage: React.FC<Props> = ({ incidents, onSelectIncident }) => {
  const [incFilter, setIncFilter] = useState<string>('all');

  const entries = useMemo(
    () =>
      incidents
        .filter((inc) => incFilter === 'all' || inc.incident_id === incFilter)
        .flatMap((inc) =>
          inc.timeline.map((t) => ({
            ...t,
            incident_id: inc.incident_id,
            severity: inc.severity,
            is_multi_stage: inc.is_multi_stage,
          }))
        )
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
    [incidents, incFilter]
  );

  return (
    <div className="space-y-4">
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
        <div>
          <h3 className="t-primary flex items-center gap-2 text-sm font-semibold">
            <Clock className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Chronological Attack Progression Timeline
          </h3>
          <p className="t-muted mt-0.5 text-xs">
            Correlated kill-chain stages across endpoint, network, and identity telemetry.
          </p>
        </div>

        <select
          value={incFilter}
          onChange={(e) => setIncFilter(e.target.value)}
          className="soc-input rounded-lg px-3 py-1.5 font-mono text-xs"
        >
          <option value="all">All Correlated Incidents ({incidents.length})</option>
          {incidents.map((inc) => (
            <option key={inc.incident_id} value={inc.incident_id}>
              {inc.incident_id} · {inc.severity.toUpperCase()}
            </option>
          ))}
        </select>
      </div>

      {entries.length === 0 ? (
        <div className="soc-card t-muted rounded-xl py-12 text-center text-xs">
          No attack timeline events recorded yet.
        </div>
      ) : (
        <div
          className="relative ml-4 space-y-3 pl-6"
          style={{ borderLeft: '2px solid var(--border-strong)' }}
        >
          {entries.map((item, idx) => (
            <div
              key={`${item.alert_id}-${idx}`}
              className="soc-card relative rounded-xl p-4 transition"
            >
              <span
                className="absolute -left-[33px] top-5 flex h-4 w-4 items-center justify-center rounded-full border-2 border-blue-500"
                style={{ backgroundColor: 'var(--bg-surface)' }}
              >
                <span className="h-1.5 w-1.5 rounded-full bg-blue-500" />
              </span>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="t-accent font-mono text-xs font-semibold">
                    {fmtTime(item.timestamp)}
                  </span>
                  <Badge label={item.severity} />
                  <span className="rounded border border-violet-500/30 bg-violet-500/12 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-violet-700 dark:text-violet-300">
                    {item.stage}
                  </span>
                  {item.is_multi_stage && (
                    <span className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-600 dark:text-amber-300">
                      <GitBranch className="h-3 w-3" /> Kill-Chain Stage
                    </span>
                  )}
                </div>
                <button
                  onClick={() => onSelectIncident(item.incident_id)}
                  className="t-accent font-mono text-xs font-semibold hover:underline"
                >
                  {item.incident_id} →
                </button>
              </div>
              <div className="t-primary mt-2 text-sm font-medium">{item.summary}</div>
              <div className="t-muted mt-1.5 flex flex-wrap gap-5 text-xs">
                <span>
                  Rule: <code className="t-secondary">{item.rule_id}</code>
                </span>
                <span>
                  Host: <code className="t-secondary">{item.host}</code>
                </span>
                <span>
                  Source IP: <code className="t-secondary">{item.source_ip || 'local'}</code>
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
