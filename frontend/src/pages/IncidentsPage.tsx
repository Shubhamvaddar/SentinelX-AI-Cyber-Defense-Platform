import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  Bot,
  Download,
  Eye,
  FileCheck2,
  MessageSquarePlus,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { api } from '../api';
import { Badge, fmtTime } from '../components/Badge';
import { JsonModal } from '../components/JsonModal';
import type {
  AIInvestigationReport,
  AlertRecord,
  IncidentRecord,
  SecurityEvent,
} from '../types';

interface Props {
  incidents: IncidentRecord[];
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export const IncidentsPage: React.FC<Props> = ({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  onRefresh,
  onNotify,
}) => {
  const [detail, setDetail] = useState<{
    incident: IncidentRecord;
    alerts: AlertRecord[];
    events: SecurityEvent[];
    ai_investigations: AIInvestigationReport[];
  } | null>(null);
  const [aiQuestion, setAiQuestion] = useState('');
  const [preferCloud, setPreferCloud] = useState(true);
  const [aiBusy, setAiBusy] = useState(false);
  const [noteText, setNoteText] = useState('');
  const [inspectEvent, setInspectEvent] = useState<SecurityEvent | null>(null);

  const activeId = selectedIncidentId || incidents[0]?.incident_id || null;

  const loadDetail = async (id: string) => {
    const res = await api.incidentDetail(id);
    setDetail(res);
  };

  useEffect(() => {
    if (activeId) {
      loadDetail(activeId);
    } else {
      setDetail(null);
    }
  }, [activeId, incidents.length]);

  const runAi = async () => {
    if (!activeId) return;
    setAiBusy(true);
    try {
      const report = await api.investigateIncident(activeId, aiQuestion || undefined, preferCloud);
      await loadDetail(activeId);
      onNotify(
        `AI Investigation complete (${report.analysis_mode}) — ${report.cited_evidence_ids.length} evidence IDs verified.`
      );
    } finally {
      setAiBusy(false);
    }
  };

  const changeStatus = async (status: IncidentRecord['status']) => {
    if (!activeId) return;
    await api.updateIncidentStatus(activeId, status);
    await loadDetail(activeId);
    onRefresh();
    onNotify(`Incident ${activeId} moved to ${status.toUpperCase()}.`);
  };

  const addNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeId || !noteText.trim()) return;
    await api.addIncidentNote(activeId, noteText.trim());
    setNoteText('');
    await loadDetail(activeId);
  };

  const triggerPlaybook = async (playbookId: string, target: string) => {
    if (!activeId) return;
    const act = await api.requestSoarAction({
      playbook_id: playbookId,
      incident_id: activeId,
      target,
      justification: `Recommended during investigation of ${activeId}`,
    });
    onNotify(`SOAR Playbook ${playbookId} queued (${act.status.toUpperCase()}).`);
    onRefresh();
  };

  const captureDfir = async () => {
    if (!activeId) return;
    const art = await api.captureEvidence(activeId);
    onNotify(`DFIR bundle ${art.evidence_id} preserved (SHA-256: ${art.sha256_hash.slice(0, 12)}...).`);
    onRefresh();
  };

  const downloadReport = async () => {
    if (!activeId) return;
    const md = await api.exportIncidentReport(activeId);
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeId}-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const latestAi = detail?.ai_investigations[0] || null;
  const inc = detail?.incident || null;
  const rb = inc?.risk_breakdown;

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left Queue */}
      <div className="space-y-2.5 lg:col-span-4">
        <div className="soc-card flex items-center justify-between rounded-xl px-4 py-3">
          <span className="t-secondary text-xs font-semibold uppercase tracking-wider">
            Incident Queue
          </span>
          <span className="soc-subcard t-accent rounded px-2 py-0.5 font-mono text-[11px] font-semibold">
            {incidents.length}
          </span>
        </div>
        <div className="max-h-[78vh] space-y-2 overflow-y-auto pr-1">
          {incidents.map((item) => {
            const active = item.incident_id === activeId;
            return (
              <button
                key={item.incident_id}
                onClick={() => onSelectIncident(item.incident_id)}
                className={`w-full rounded-xl p-3.5 text-left transition ${
                  active
                    ? 'soc-card border-blue-500 ring-1 ring-blue-500/35'
                    : 'soc-card soc-row-hover opacity-90 hover:opacity-100'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="t-accent font-mono text-xs font-semibold">
                    {item.incident_id}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Badge label={item.severity} />
                    <span className="soc-subcard t-primary tabular-nums rounded px-1.5 py-0.5 font-mono text-xs font-bold">
                      {item.risk_score}
                    </span>
                  </div>
                </div>
                <div className="t-primary mt-1.5 text-xs font-medium line-clamp-2">
                  {item.title}
                </div>
                <div className="t-muted mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <Badge label={item.status} />
                  <span className="font-mono">
                    {item.alert_ids.length} alerts · {item.event_ids.length} events
                  </span>
                </div>
              </button>
            );
          })}
          {incidents.length === 0 && (
            <div className="soc-card t-muted rounded-xl p-8 text-center text-xs">
              No incidents created yet.
            </div>
          )}
        </div>
      </div>

      {/* Right Workbench */}
      <div className="space-y-4 lg:col-span-8">
        {!inc ? (
          <div className="soc-card t-muted rounded-xl p-12 text-center text-xs">
            Select an incident from the queue to open evidence, AI triage, and response playbooks.
          </div>
        ) : (
          <>
            <div className="soc-card space-y-4 rounded-xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="t-accent font-mono text-xs font-semibold">
                      {inc.incident_id}
                    </span>
                    <Badge label={inc.severity} />
                    <Badge label={inc.status} />
                    {inc.is_multi_stage && (
                      <span className="rounded border border-violet-500/35 bg-violet-500/12 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-violet-700 dark:text-violet-300">
                        Multi-Stage Attack Chain
                      </span>
                    )}
                  </div>
                  <h2 className="t-primary mt-1.5 text-base font-semibold">{inc.title}</h2>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={captureDfir}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                  >
                    <FileCheck2 className="h-3.5 w-3.5" /> Preserve DFIR
                  </button>
                  <button
                    onClick={downloadReport}
                    className="soc-subcard soc-row-hover t-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold"
                  >
                    <Download className="h-3.5 w-3.5" /> Export Report
                  </button>
                </div>
              </div>

              <div
                className="flex flex-wrap items-center gap-1.5 pt-3 text-xs"
                style={{ borderTop: '1px solid var(--border-subtle)' }}
              >
                <span className="t-muted mr-2 text-[11px] font-semibold uppercase tracking-wider">
                  Workflow Stage:
                </span>
                {(['new', 'investigating', 'contained', 'resolved', 'closed'] as const).map((st) => (
                  <button
                    key={st}
                    onClick={() => changeStatus(st)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wide transition ${
                      inc.status === st
                        ? 'btn-primary'
                        : 'soc-subcard soc-row-hover t-secondary'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            {rb && (
              <div className="soc-card space-y-3 rounded-xl p-4">
                <div className="flex items-center justify-between">
                  <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
                    <ShieldAlert className="h-4 w-4 text-amber-500" />
                    Multi-Factor Risk Scoring Attribution
                  </h3>
                  <span className="tabular-nums font-mono text-lg font-bold text-amber-600 dark:text-amber-300">
                    {rb.total_score} / 100
                  </span>
                </div>
                <div
                  className="flex h-2 w-full overflow-hidden rounded-full"
                  style={{ backgroundColor: 'var(--chart-track)' }}
                >
                  <div className="bg-indigo-500" style={{ width: `${rb.base_severity_points}%` }} title={`Base Severity: +${rb.base_severity_points}`} />
                  <div className="bg-sky-500" style={{ width: `${rb.asset_criticality_points}%` }} title={`Asset Criticality: +${rb.asset_criticality_points}`} />
                  <div className="bg-amber-500" style={{ width: `${rb.confidence_frequency_points}%` }} title={`Confidence/Hits: +${rb.confidence_frequency_points}`} />
                  <div className="bg-rose-500" style={{ width: `${rb.threat_intel_points}%` }} title={`Threat Intel: +${rb.threat_intel_points}`} />
                  <div className="bg-violet-500" style={{ width: `${rb.correlation_chain_points}%` }} title={`Correlation: +${rb.correlation_chain_points}`} />
                </div>
                <div className="grid grid-cols-2 gap-2.5 text-[11px] sm:grid-cols-5">
                  <div className="soc-subcard rounded-lg p-2.5">
                    <div className="t-muted">Base Severity</div>
                    <div className="t-primary tabular-nums mt-0.5 font-mono text-sm font-semibold">
                      +{rb.base_severity_points}
                    </div>
                  </div>
                  <div className="soc-subcard rounded-lg p-2.5">
                    <div className="t-muted">Asset Criticality</div>
                    <div className="t-primary tabular-nums mt-0.5 font-mono text-sm font-semibold">
                      +{rb.asset_criticality_points}
                    </div>
                  </div>
                  <div className="soc-subcard rounded-lg p-2.5">
                    <div className="t-muted">Confidence / Hits</div>
                    <div className="t-primary tabular-nums mt-0.5 font-mono text-sm font-semibold">
                      +{rb.confidence_frequency_points}
                    </div>
                  </div>
                  <div className="soc-subcard rounded-lg p-2.5">
                    <div className="t-muted">Threat Intel</div>
                    <div className="tabular-nums mt-0.5 font-mono text-sm font-semibold text-rose-600 dark:text-rose-300">
                      +{rb.threat_intel_points}
                    </div>
                  </div>
                  <div className="soc-subcard rounded-lg p-2.5">
                    <div className="t-muted">Correlation</div>
                    <div className="tabular-nums mt-0.5 font-mono text-sm font-semibold text-violet-600 dark:text-violet-300">
                      +{rb.correlation_chain_points}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* AI Analyst */}
            <div className="soc-card space-y-3 rounded-xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
                  <Bot className="h-4 w-4 text-violet-500" />
                  Evidence-Grounded AI Security Analyst
                </h3>
                <div className="flex items-center gap-3">
                  <label className="t-secondary flex items-center gap-1.5 text-[11px]">
                    <input
                      type="checkbox"
                      checked={preferCloud}
                      onChange={(e) => setPreferCloud(e.target.checked)}
                    />
                    Cloud LLM + Offline Fallback
                  </label>
                  <button
                    onClick={runAi}
                    disabled={aiBusy}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-violet-500 disabled:opacity-50"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    {aiBusy ? 'Analyzing...' : 'Run AI Investigation'}
                  </button>
                </div>
              </div>

              <input
                value={aiQuestion}
                onChange={(e) => setAiQuestion(e.target.value)}
                placeholder="Ask a focused investigation question (optional)..."
                className="soc-input w-full rounded-lg px-3 py-2 text-xs"
              />

              {latestAi ? (
                <div className="soc-subcard space-y-3.5 rounded-xl p-4 text-xs">
                  {latestAi.prompt_injection_detected && (
                    <div className="flex items-start gap-2.5 rounded-lg border border-rose-300 bg-rose-50 p-3 text-rose-800 dark:border-rose-500/50 dark:bg-rose-500/15 dark:text-rose-200">
                      <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                      <div>
                        <strong>Prompt Injection Firewall Alert:</strong> Untrusted telemetry attempted instruction override in{' '}
                        {latestAi.prompt_injection_findings.map((f) => f.event_id).join(', ')}. Malicious directives were sanitized before analysis.
                      </div>
                    </div>
                  )}

                  <div
                    className="t-muted flex flex-wrap items-center justify-between gap-2 pb-2 text-[11px]"
                    style={{ borderBottom: '1px solid var(--border-subtle)' }}
                  >
                    <span>
                      Engine:{' '}
                      <code className="text-violet-600 dark:text-violet-300">
                        {latestAi.analysis_mode}
                      </code>{' '}
                      ({latestAi.provider_used})
                    </span>
                    <span className="tabular-nums">
                      Confidence:{' '}
                      <strong className="t-accent">{Math.round(latestAi.confidence * 100)}%</strong> · Cited Evidence:{' '}
                      <strong className="text-emerald-600 dark:text-emerald-300">
                        {latestAi.cited_evidence_ids.length}
                      </strong>
                    </span>
                  </div>

                  <p className="t-primary leading-relaxed">{latestAi.summary}</p>

                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-300">
                      Confirmed Facts (Verified Citations)
                    </div>
                    <ul className="space-y-1.5">
                      {latestAi.confirmed_facts.map((f, i) => (
                        <li key={i} className="soc-card rounded-lg p-2.5 t-secondary">
                          <div>{f.statement}</div>
                          <div className="mt-1.5 flex flex-wrap gap-1">
                            {f.evidence_ids.map((eid) => (
                              <span
                                key={eid}
                                className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300"
                              >
                                {eid}
                              </span>
                            ))}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {latestAi.hypotheses.length > 0 && (
                    <div>
                      <div className="t-accent mb-1.5 text-[11px] font-semibold uppercase tracking-wider">
                        Analytical Hypotheses
                      </div>
                      <ul className="space-y-1.5">
                        {latestAi.hypotheses.map((h, i) => (
                          <li key={i} className="soc-card t-secondary rounded-lg p-2.5">
                            <strong className="t-primary">{h.hypothesis}</strong> (
                            {Math.round(h.confidence * 100)}%) — {h.rationale}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {latestAi.uncertainty_notes.length > 0 && (
                    <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 dark:border-amber-500/35 dark:bg-amber-500/10">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-800 dark:text-amber-300">
                        Uncertainty &amp; Telemetry Gaps
                      </div>
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-amber-900 dark:text-amber-100/90">
                        {latestAi.uncertainty_notes.map((u, i) => (
                          <li key={i}>{u}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div>
                    <div className="t-secondary mb-1.5 text-[11px] font-semibold uppercase tracking-wider">
                      Recommended Containment Playbooks (Human Approval Enforced)
                    </div>
                    <div className="space-y-1.5">
                      {latestAi.recommended_actions.map((rec) => {
                        const target =
                          rec.playbook_id === 'PB-BLOCK-IP'
                            ? inc.source_ips[0] || '198.51.100.44'
                            : rec.playbook_id === 'PB-ISOLATE-HOST'
                              ? inc.affected_hosts[0] || 'sentinel-linux-01'
                              : inc.incident_id;
                        return (
                          <div
                            key={rec.action_id}
                            className="soc-card flex flex-wrap items-center justify-between gap-2 rounded-lg p-2.5"
                          >
                            <div>
                              <div className="t-primary font-medium">{rec.description}</div>
                              <div className="t-muted text-[11px]">{rec.rationale}</div>
                            </div>
                            {rec.playbook_id && (
                              <button
                                onClick={() => triggerPlaybook(rec.playbook_id!, target)}
                                className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-800 hover:bg-amber-500/25 dark:text-amber-200"
                              >
                                Queue {rec.playbook_id}
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              ) : (
                <p className="t-muted text-xs">
                  Run AI Investigation to synthesize confirmed facts, hypotheses, uncertainty caveats, and approval-gated response recommendations.
                </p>
              )}
            </div>

            {/* Events & Notes */}
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <div className="soc-card rounded-xl p-4">
                <h3 className="t-secondary text-xs font-semibold uppercase tracking-wider">
                  Correlated Telemetry ({detail?.events.length ?? 0})
                </h3>
                <div className="mt-2.5 max-h-60 space-y-1.5 overflow-y-auto text-[11px]">
                  {detail?.events.map((ev) => (
                    <div
                      key={ev.event_id}
                      className="soc-subcard flex items-start justify-between gap-2 rounded-lg p-2 font-mono"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex justify-between">
                          <span className="t-accent font-semibold">{ev.event_id}</span>
                          <span className="t-muted">{fmtTime(ev.timestamp)}</span>
                        </div>
                        <div className="t-primary">
                          [{ev.source}] {ev.event_type} · {ev.host}
                        </div>
                        <div className="t-muted truncate">{ev.raw_log}</div>
                      </div>
                      <button
                        onClick={() => setInspectEvent(ev)}
                        className="soc-card soc-row-hover t-secondary shrink-0 rounded p-1"
                        title="Inspect JSON"
                      >
                        <Eye className="h-3 w-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div className="soc-card space-y-3 rounded-xl p-4">
                <h3 className="t-secondary flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider">
                  <MessageSquarePlus className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                  Analyst Case Notes
                </h3>
                <div className="max-h-40 space-y-1.5 overflow-y-auto text-xs">
                  {inc.notes.map((n, idx) => (
                    <div key={idx} className="soc-subcard rounded-lg p-2.5">
                      <div className="t-muted text-[10px]">
                        {n.author} · {fmtTime(n.timestamp)}
                      </div>
                      <div className="t-primary mt-0.5">{n.content}</div>
                    </div>
                  ))}
                  {inc.notes.length === 0 && (
                    <p className="t-muted">No investigation notes logged yet.</p>
                  )}
                </div>
                <form onSubmit={addNote} className="flex gap-2">
                  <input
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Record triage finding or escalation decision..."
                    className="soc-input flex-1 rounded-lg px-3 py-1.5 text-xs"
                  />
                  <button
                    type="submit"
                    className="soc-subcard soc-row-hover t-primary rounded-lg px-3 py-1.5 text-xs font-semibold"
                  >
                    Save
                  </button>
                </form>
              </div>
            </div>
          </>
        )}
      </div>

      {inspectEvent && (
        <JsonModal
          title={`Correlated Event Detail · ${inspectEvent.event_type}`}
          subtitle={inspectEvent.event_id}
          payload={inspectEvent}
          onClose={() => setInspectEvent(null)}
        />
      )}
    </div>
  );
};
