import React, { useState } from 'react';
import { Plus, Radar, RefreshCw, Server, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import { Badge, fmtTime } from '../components/Badge';
import { StatCard } from '../components/StatCard';
import type { AssetRecord } from '../types';

interface Props {
  assets: AssetRecord[];
  onRefresh: () => void;
  onCollectHost: () => void;
}

export const EndpointsPage: React.FC<Props> = ({ assets, onRefresh, onCollectHost }) => {
  const [cidr, setCidr] = useState('127.0.0.1/32');
  const [scanResult, setScanResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('');
  const [authorized, setAuthorized] = useState(false);

  const authorizedCount = assets.filter((a) => a.is_authorized).length;
  const isolatedCount = assets.filter((a) => a.status === 'isolated').length;
  const rogueCount = assets.filter((a) => !a.is_authorized).length;

  const runScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setScanResult(null);
    try {
      const res = await api.scanAssets(cidr, false);
      setScanResult(JSON.stringify(res, null, 2));
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    }
  };

  const addAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname || !ip) return;
    setError(null);
    try {
      await api.upsertAsset({
        hostname,
        ip_address: ip,
        os_type: 'Linux Lab Endpoint',
        role: authorized ? 'endpoint' : 'rogue-device',
        is_authorized: authorized,
        status: authorized ? 'online' : 'unknown',
      });
      setHostname('');
      setIp('');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register asset');
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Total Assets"
          value={assets.length}
          subtitle={`${authorizedCount} authorized endpoints`}
          icon={Server}
        />
        <StatCard
          label="Isolated / Contained"
          value={isolatedCount}
          subtitle="Active network quarantine state"
          icon={ShieldCheck}
          accentClass="text-amber-600 dark:text-amber-400"
          iconBgClass="bg-amber-50 border-amber-200 dark:bg-amber-500/10 dark:border-amber-500/25"
        />
        <StatCard
          label="Rogue / Unverified"
          value={rogueCount}
          subtitle="Triggers SX-RULE-012 alert"
          icon={ShieldAlert}
          accentClass="text-rose-600 dark:text-rose-400"
          iconBgClass="bg-rose-50 border-rose-200 dark:bg-rose-500/10 dark:border-rose-500/25"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <form onSubmit={runScan} className="soc-card space-y-3 rounded-xl p-4">
          <div className="flex items-center justify-between">
            <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
              <Radar className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              Authorized Lab Asset Discovery
            </h3>
            <button
              type="button"
              onClick={onCollectHost}
              className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
            >
              <RefreshCw className="h-3 w-3" /> Collect Host &amp; FIM
            </button>
          </div>
          <p className="t-muted text-xs">
            Strictly scoped to RFC-1918 / loopback lab CIDRs. Out-of-scope public targets return HTTP 403.
          </p>
          <div className="flex gap-2">
            <input
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              placeholder="10.10.10.0/24 or 127.0.0.1/32"
              className="soc-input flex-1 rounded-lg px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Discover
            </button>
          </div>
          {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
          {scanResult && (
            <pre className="soc-subcard max-h-40 overflow-auto rounded-lg p-2.5 text-[11px] text-emerald-700 dark:text-emerald-300">
              {scanResult}
            </pre>
          )}
        </form>

        <form onSubmit={addAsset} className="soc-card space-y-3 rounded-xl p-4">
          <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <Plus className="h-4 w-4 text-amber-500" />
            Onboard / Simulate Unknown Endpoint
          </h3>
          <p className="t-muted text-xs">
            Leaving &quot;Authorized&quot; unchecked simulates rogue hardware discovery (Rule SX-RULE-012).
          </p>
          <div className="grid grid-cols-2 gap-2">
            <input
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Hostname (e.g. rogue-pi-01)"
              className="soc-input rounded-lg px-3 py-1.5 text-xs"
            />
            <input
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="Lab IP (e.g. 10.10.10.95)"
              className="soc-input rounded-lg px-3 py-1.5 font-mono text-xs"
            />
          </div>
          <div className="flex items-center justify-between pt-1">
            <label className="t-secondary flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              Authorized Enterprise / Lab Asset
            </label>
            <button
              type="submit"
              className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-500/25 dark:text-amber-200"
            >
              Register Asset
            </button>
          </div>
        </form>
      </div>

      {/* Asset Table */}
      <div className="soc-card overflow-hidden rounded-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Hostname</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">Operating System</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Criticality</th>
                <th className="px-4 py-3">Open Ports</th>
                <th className="px-4 py-3">Posture</th>
                <th className="px-4 py-3">Last Seen</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {assets.map((asset) => (
                <tr key={asset.asset_id} className="soc-row-hover">
                  <td className="t-primary px-4 py-3 font-mono font-semibold">{asset.hostname}</td>
                  <td className="t-accent px-4 py-3 font-mono">{asset.ip_address}</td>
                  <td className="t-secondary px-4 py-3">{asset.os_type}</td>
                  <td className="t-muted px-4 py-3 font-mono text-[11px]">{asset.role}</td>
                  <td className="tabular-nums px-4 py-3 font-mono text-amber-600 dark:text-amber-300">
                    {asset.criticality.toFixed(1)} / 3.0
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {asset.open_ports.slice(0, 6).map((p) => (
                        <span
                          key={p}
                          className="soc-subcard t-secondary rounded px-1.5 py-0.5 font-mono text-[10px]"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <Badge label={asset.status} />
                      {!asset.is_authorized && <Badge label="rogue" tone="critical" />}
                    </div>
                  </td>
                  <td className="t-muted px-4 py-3 font-mono text-[11px] whitespace-nowrap">
                    {fmtTime(asset.last_seen)}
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
