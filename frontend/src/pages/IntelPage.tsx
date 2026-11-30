import React, { useMemo, useState } from 'react';
import { Database, Plus, Search, ShieldCheck, ShieldOff, Trash2 } from 'lucide-react';
import { api } from '../api';
import { Badge, fmtTime } from '../components/Badge';
import { StatCard } from '../components/StatCard';
import type { IOCRecord } from '../types';

interface Props {
  iocs: IOCRecord[];
  onRefresh: () => void;
}

export const IntelPage: React.FC<Props> = ({ iocs, onRefresh }) => {
  const [lookupVal, setLookupVal] = useState('');
  const [lookupRes, setLookupRes] = useState<{
    query: string;
    matched: boolean;
    results: IOCRecord[];
  } | null>(null);
  const [iocType, setIocType] = useState<'ip' | 'domain' | 'hash' | 'url'>('ip');
  const [value, setValue] = useState('');
  const [threatType, setThreatType] = useState('c2_sim_indicator');
  const [confidence, setConfidence] = useState(0.9);
  const [isAllowlisted, setIsAllowlisted] = useState(false);

  const stats = useMemo(
    () => ({
      active: iocs.filter((i) => !i.is_expired && !i.is_allowlisted).length,
      allowlisted: iocs.filter((i) => i.is_allowlisted).length,
      expired: iocs.filter((i) => i.is_expired).length,
    }),
    [iocs]
  );

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupVal.trim()) return;
    const res = await api.lookupIoc(lookupVal.trim());
    setLookupRes(res);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!value.trim()) return;
    await api.createIoc({
      ioc_type: iocType,
      value: value.trim(),
      threat_type: threatType,
      confidence,
      severity: isAllowlisted ? 'low' : 'high',
      is_allowlisted: isAllowlisted,
      ttl_days: 90,
      source: 'analyst-manual',
    });
    setValue('');
    onRefresh();
  };

  const handleDelete = async (id: string) => {
    await api.deleteIoc(id);
    onRefresh();
  };

  const handlePurge = async () => {
    await api.purgeExpiredIocs();
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Active Malicious IOCs"
          value={stats.active}
          subtitle="Live feed & lab test indicators"
          icon={Database}
          accentClass="text-rose-600 dark:text-rose-400"
          iconBgClass="bg-rose-50 border-rose-200 dark:bg-rose-500/10 dark:border-rose-500/25"
        />
        <StatCard
          label="FP Suppression Allowlist"
          value={stats.allowlisted}
          subtitle="Trusted infra & mirrors"
          icon={ShieldCheck}
          accentClass="text-emerald-600 dark:text-emerald-400"
          iconBgClass="bg-emerald-50 border-emerald-200 dark:bg-emerald-500/10 dark:border-emerald-500/25"
        />
        <StatCard
          label="Expired Indicators"
          value={stats.expired}
          subtitle="Automatically excluded from alerts"
          icon={ShieldOff}
          accentClass="t-muted"
          iconBgClass="soc-subcard"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <form onSubmit={handleLookup} className="soc-card space-y-3 rounded-xl p-4">
          <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <Search className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            IOC Reputation Lookup
          </h3>
          <div className="flex gap-2">
            <input
              value={lookupVal}
              onChange={(e) => setLookupVal(e.target.value)}
              placeholder="Lookup IP, domain, or SHA-256 hash (e.g. 198.51.100.44)"
              className="soc-input flex-1 rounded-lg px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Lookup
            </button>
          </div>
          {lookupRes && (
            <div className="soc-subcard rounded-lg p-3 text-xs">
              <div className="t-primary font-medium">
                Observable: <code className="t-accent">{lookupRes.query}</code> —{' '}
                {lookupRes.matched ? (
                  <span className="font-semibold text-rose-600 dark:text-rose-400">
                    MATCHED ({lookupRes.results.length})
                  </span>
                ) : (
                  <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                    No threat match
                  </span>
                )}
              </div>
              {lookupRes.results.map((r) => (
                <div key={r.ioc_id} className="t-muted mt-1.5 font-mono text-[11px]">
                  {r.threat_type} · conf {Math.round(r.confidence * 100)}% · allowlisted:{' '}
                  {String(r.is_allowlisted)} · expired: {String(r.is_expired)}
                </div>
              ))}
            </div>
          )}
        </form>

        <form onSubmit={handleCreate} className="soc-card space-y-3 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
              <Plus className="h-4 w-4 text-emerald-500" />
              Add Threat Indicator / Allowlist Entry
            </h3>
            <button
              type="button"
              onClick={handlePurge}
              className="soc-subcard soc-row-hover t-secondary rounded-md px-2.5 py-1 text-[11px]"
            >
              Purge Expired
            </button>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <select
              value={iocType}
              onChange={(e) => setIocType(e.target.value as 'ip' | 'domain' | 'hash' | 'url')}
              className="soc-input rounded-lg px-2.5 py-1.5 text-xs"
            >
              <option value="ip">IP Address</option>
              <option value="domain">Domain</option>
              <option value="hash">SHA-256 Hash</option>
              <option value="url">URL</option>
            </select>
            <input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="Indicator value"
              className="soc-input col-span-2 rounded-lg px-3 py-1.5 font-mono text-xs"
            />
          </div>
          <div className="grid grid-cols-3 items-center gap-2">
            <input
              value={threatType}
              onChange={(e) => setThreatType(e.target.value)}
              placeholder="Threat type"
              className="soc-input rounded-lg px-3 py-1.5 text-xs"
            />
            <input
              type="number"
              min={0}
              max={1}
              step={0.05}
              value={confidence}
              onChange={(e) => setConfidence(Number(e.target.value))}
              className="soc-input rounded-lg px-3 py-1.5 text-xs"
            />
            <label className="t-secondary flex items-center gap-1.5 text-xs">
              <input
                type="checkbox"
                checked={isAllowlisted}
                onChange={(e) => setIsAllowlisted(e.target.checked)}
              />
              Allowlist (FP)
            </label>
          </div>
          <button
            type="submit"
            className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Save Indicator
          </button>
        </form>
      </div>

      <div className="soc-card overflow-hidden rounded-xl">
        <div
          className="flex items-center justify-between px-4 py-3"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <span className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <Database className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Indicator Repository ({iocs.length})
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Indicator Value</th>
                <th className="px-4 py-3">Classification</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Expires</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {iocs.map((ioc) => (
                <tr key={ioc.ioc_id} className="soc-row-hover">
                  <td className="t-accent px-4 py-2.5 font-mono uppercase">{ioc.ioc_type}</td>
                  <td className="t-primary max-w-xs truncate px-4 py-2.5 font-mono">{ioc.value}</td>
                  <td className="t-secondary px-4 py-2.5">{ioc.threat_type}</td>
                  <td className="t-primary tabular-nums px-4 py-2.5 font-mono">
                    {Math.round(ioc.confidence * 100)}%
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    {ioc.is_allowlisted ? (
                      <Badge label="allowlisted" tone="online" />
                    ) : ioc.is_expired ? (
                      <Badge label="expired" tone="false_positive" />
                    ) : (
                      <Badge label={ioc.severity} />
                    )}
                  </td>
                  <td className="t-muted px-4 py-2.5 font-mono text-[11px] whitespace-nowrap">
                    {fmtTime(ioc.expires_at)}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      onClick={() => handleDelete(ioc.ioc_id)}
                      className="t-muted hover:text-rose-500"
                      title="Delete IOC"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
