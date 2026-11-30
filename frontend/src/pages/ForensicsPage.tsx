import React from 'react';
import { BarChart3, CheckCircle2, FileCheck2, RefreshCw, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import { Badge, fmtTime } from '../components/Badge';
import type {
  ChainOfCustodyRecord,
  EvidenceArtifactRecord,
  ValidationMetrics,
} from '../types';

interface Props {
  artifacts: EvidenceArtifactRecord[];
  custody: ChainOfCustodyRecord[];
  metrics: ValidationMetrics | null;
  onRefresh: () => void;
  onRefreshMetrics: (force: boolean) => void;
  onNotify: (msg: string) => void;
}

export const ForensicsPage: React.FC<Props> = ({
  artifacts,
  custody,
  metrics,
  onRefresh,
  onRefreshMetrics,
  onNotify,
}) => {
  const handleVerify = async (id: string) => {
    const res = await api.verifyEvidence(id);
    onNotify(`${res.evidence_id}: ${res.status} — ${res.details}`);
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="soc-card space-y-3 rounded-xl p-5">
        <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
          <FileCheck2 className="h-4 w-4 text-emerald-500" />
          DFIR Forensic Evidence Vault ({artifacts.length})
        </h3>

        <div className="space-y-2.5">
          {artifacts.map((art) => (
            <div key={art.evidence_id} className="soc-subcard rounded-lg p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="t-accent font-mono font-semibold">{art.evidence_id}</span>
                  <Badge label={art.integrity_status} />
                  <span className="t-primary font-mono">{art.artifact_name}</span>
                </div>
                <button
                  onClick={() => handleVerify(art.evidence_id)}
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                >
                  <ShieldCheck className="h-3.5 w-3.5" /> Verify SHA-256
                </button>
              </div>
              <div className="t-muted mt-2 font-mono text-[11px] break-all">
                SHA-256: <span className="t-primary">{art.sha256_hash}</span> · {art.size_bytes} bytes · Verified:{' '}
                {fmtTime(art.last_verified_at)}
              </div>
            </div>
          ))}
          {artifacts.length === 0 && (
            <p className="t-muted py-6 text-center text-xs">
              No forensic evidence bundles preserved yet. Capture evidence from Incident Investigation.
            </p>
          )}
        </div>
      </div>

      {/* Chain of Custody */}
      <div className="soc-card overflow-hidden rounded-xl">
        <div
          className="t-secondary px-5 py-3.5 text-xs font-semibold uppercase tracking-wider"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          Chain of Custody Ledger ({custody.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Evidence ID</th>
                <th className="px-4 py-2.5">Custody Event</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Notes</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {custody.slice(0, 20).map((c) => (
                <tr key={c.custody_id}>
                  <td className="t-muted px-4 py-2 font-mono text-[11px]">
                    {fmtTime(c.timestamp)}
                  </td>
                  <td className="t-accent px-4 py-2 font-mono">{c.evidence_id}</td>
                  <td className="px-4 py-2 font-mono text-emerald-600 dark:text-emerald-300">
                    {c.action}
                  </td>
                  <td className="t-primary px-4 py-2 font-mono">{c.actor}</td>
                  <td className="t-secondary px-4 py-2">{c.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Benchmarks */}
      <div className="soc-card space-y-4 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <BarChart3 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Detection Assurance &amp; Performance Benchmarks
          </h3>
          <button
            onClick={() => onRefreshMetrics(true)}
            className="t-accent inline-flex items-center gap-1.5 rounded-lg border border-blue-500/35 bg-blue-500/10 px-3 py-1.5 text-xs font-semibold hover:bg-blue-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Re-run Evaluation Suite
          </button>
        </div>

        {metrics && (
          <>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6 text-xs">
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">Detection Rate</div>
                <div className="tabular-nums mt-1 font-mono text-lg font-bold text-emerald-600 dark:text-emerald-300">
                  {metrics.scenarios_detected}/{metrics.scenarios_total} (
                  {Math.round(metrics.detection_rate * 100)}%)
                </div>
              </div>
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">False Positives</div>
                <div className="tabular-nums mt-1 font-mono text-lg font-bold text-emerald-600 dark:text-emerald-300">
                  {metrics.false_positives}/{metrics.benign_events_tested}
                </div>
              </div>
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">Median Latency</div>
                <div className="t-accent tabular-nums mt-1 font-mono text-lg font-bold">
                  {metrics.median_detection_latency_ms} ms
                </div>
              </div>
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">Throughput</div>
                <div className="t-accent tabular-nums mt-1 font-mono text-lg font-bold">
                  {metrics.ingestion_throughput_eps} ev/s
                </div>
              </div>
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">F1 Score</div>
                <div className="tabular-nums mt-1 font-mono text-lg font-bold text-violet-600 dark:text-violet-300">
                  {metrics.f1_score}
                </div>
              </div>
              <div className="soc-subcard rounded-lg p-3">
                <div className="t-muted">Process RSS</div>
                <div className="t-primary tabular-nums mt-1 font-mono text-lg font-bold">
                  {metrics.process_rss_mb} MB
                </div>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="soc-thead text-[11px] uppercase tracking-wider">
                  <tr>
                    <th className="px-3 py-2.5">Scenario</th>
                    <th className="px-3 py-2.5">Events</th>
                    <th className="px-3 py-2.5">Result</th>
                    <th className="px-3 py-2.5">Rules Triggered</th>
                    <th className="px-3 py-2.5">Multi-Stage</th>
                    <th className="px-3 py-2.5">Processing</th>
                  </tr>
                </thead>
                <tbody className="soc-divide">
                  {metrics.scenario_breakdown.map((s) => (
                    <tr key={s.scenario}>
                      <td className="t-primary px-3 py-2 font-mono">{s.scenario}</td>
                      <td className="t-secondary tabular-nums px-3 py-2 font-mono">{s.events}</td>
                      <td className="px-3 py-2">
                        {s.detected ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                          </span>
                        ) : (
                          <span className="text-rose-600 dark:text-rose-400">MISS</span>
                        )}
                      </td>
                      <td className="t-accent px-3 py-2 font-mono">
                        {s.rules_triggered.join(', ')}
                      </td>
                      <td className="t-secondary px-3 py-2">{s.is_multi_stage ? 'Yes' : 'No'}</td>
                      <td className="t-muted tabular-nums px-3 py-2 font-mono">
                        {s.processing_ms} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
