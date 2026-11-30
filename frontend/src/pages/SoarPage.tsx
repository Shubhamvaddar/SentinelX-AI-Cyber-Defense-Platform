import React, { useMemo, useState } from 'react';
import { CheckCircle2, Play, RotateCcw, Shield, ShieldAlert, XCircle, Zap } from 'lucide-react';
import { api } from '../api';
import { Badge, fmtTime } from '../components/Badge';
import { StatCard } from '../components/StatCard';
import type { AuditLogRecord, PlaybookDefinition, ResponseActionRecord } from '../types';

interface Props {
  playbooks: PlaybookDefinition[];
  actions: ResponseActionRecord[];
  auditLogs: AuditLogRecord[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export const SoarPage: React.FC<Props> = ({
  playbooks,
  actions,
  auditLogs,
  onRefresh,
  onNotify,
}) => {
  const [playbookId, setPlaybookId] = useState('PB-BLOCK-IP');
  const [target, setTarget] = useState('198.51.100.44');
  const [justification, setJustification] = useState('Containment of verified lab scanner');

  const counts = useMemo(
    () => ({
      pending: actions.filter((a) => a.status === 'pending_approval').length,
      executed: actions.filter((a) => a.status === 'executed').length,
      blocked: actions.filter((a) => a.status === 'blocked_by_policy').length,
    }),
    [actions]
  );

  const handleRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await api.requestSoarAction({ playbook_id: playbookId, target, justification });
    onNotify(
      res.status === 'blocked_by_policy'
        ? `Policy Block: ${res.execution_output}`
        : `SOAR action ${res.action_id} created (${res.status.toUpperCase()}).`
    );
    onRefresh();
  };

  const handleDecide = async (actionId: string, approved: boolean) => {
    await api.decideSoarAction(actionId, approved, approved ? 'Approved by SOC lead' : 'Rejected');
    onNotify(`Action ${actionId} ${approved ? 'APPROVED & EXECUTED' : 'REJECTED'}.`);
    onRefresh();
  };

  const handleRollback = async (actionId: string) => {
    await api.rollbackSoarAction(actionId);
    onNotify(`Action ${actionId} rolled back safely.`);
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Pending Approvals"
          value={counts.pending}
          subtitle="Human-in-the-loop gate"
          icon={Zap}
          accentClass="text-amber-600 dark:text-amber-400"
          iconBgClass="bg-amber-50 border-amber-200 dark:bg-amber-500/10 dark:border-amber-500/25"
        />
        <StatCard
          label="Executed Playbooks"
          value={counts.executed}
          subtitle="Logged with rollback commands"
          icon={CheckCircle2}
          accentClass="text-emerald-600 dark:text-emerald-400"
          iconBgClass="bg-emerald-50 border-emerald-200 dark:bg-emerald-500/10 dark:border-emerald-500/25"
        />
        <StatCard
          label="Blocked by Policy"
          value={counts.blocked}
          subtitle="Out-of-scope / protected targets"
          icon={ShieldAlert}
          accentClass="text-rose-600 dark:text-rose-400"
          iconBgClass="bg-rose-50 border-rose-200 dark:bg-rose-500/10 dark:border-rose-500/25"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="soc-card space-y-2.5 rounded-xl p-4">
          <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <Shield className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Response Playbook Catalog
          </h3>
          {playbooks.map((pb) => (
            <div key={pb.playbook_id} className="soc-subcard rounded-lg p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="t-accent font-mono font-semibold">
                  {pb.playbook_id} · {pb.name}
                </span>
                <Badge
                  label={pb.requires_approval ? 'approval_required' : 'auto_safe'}
                  tone={pb.requires_approval ? 'pending_approval' : 'online'}
                />
              </div>
              <p className="t-muted mt-1">{pb.description}</p>
            </div>
          ))}
        </div>

        <form onSubmit={handleRequest} className="soc-card space-y-3 rounded-xl p-4">
          <h3 className="t-secondary flex items-center gap-2 text-xs font-semibold uppercase tracking-wider">
            <Play className="h-4 w-4 text-amber-500" />
            Dispatch Response Playbook
          </h3>
          <p className="t-muted text-xs">
            Containment requires analyst approval. Public IPs (e.g. <code>8.8.8.8</code>), protected SOC hosts, and system accounts (<code>root</code>) are blocked by policy.
          </p>
          <select
            value={playbookId}
            onChange={(e) => setPlaybookId(e.target.value)}
            className="soc-input w-full rounded-lg px-3 py-2 text-xs"
          >
            {playbooks.map((pb) => (
              <option key={pb.playbook_id} value={pb.playbook_id}>
                {pb.playbook_id} — {pb.name}
              </option>
            ))}
          </select>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Target IP, hostname, username, or incident ID"
            className="soc-input w-full rounded-lg px-3 py-2 font-mono text-xs"
          />
          <input
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Analyst justification"
            className="soc-input w-full rounded-lg px-3 py-2 text-xs"
          />
          <button
            type="submit"
            className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400"
          >
            Submit Playbook Request
          </button>
        </form>
      </div>

      {/* Action Queue */}
      <div className="soc-card rounded-xl p-4">
        <h3 className="t-secondary text-xs font-semibold uppercase tracking-wider">
          Containment &amp; Approval Queue ({actions.length})
        </h3>
        <div className="mt-3 space-y-2.5">
          {actions.map((act) => (
            <div key={act.action_id} className="soc-subcard rounded-lg p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="t-accent font-mono font-semibold">{act.action_id}</span>
                  <Badge label={act.status} />
                  <span className="t-primary font-semibold">{act.playbook_name}</span>
                  <code className="soc-card rounded px-2 py-0.5 text-amber-700 dark:text-amber-300">
                    target: {act.target}
                  </code>
                </div>
                <div className="flex items-center gap-2">
                  {act.status === 'pending_approval' && (
                    <>
                      <button
                        onClick={() => handleDecide(act.action_id, true)}
                        className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500"
                      >
                        <CheckCircle2 className="h-3 w-3" /> Approve &amp; Execute
                      </button>
                      <button
                        onClick={() => handleDecide(act.action_id, false)}
                        className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-500/25 dark:text-rose-200"
                      >
                        <XCircle className="h-3 w-3" /> Reject
                      </button>
                    </>
                  )}
                  {act.status === 'executed' && act.action_type !== 'preserve_forensic_bundle' && (
                    <button
                      onClick={() => handleRollback(act.action_id)}
                      className="inline-flex items-center gap-1 rounded-md border border-blue-500/40 bg-blue-500/15 px-2.5 py-1 text-[11px] font-semibold text-blue-700 hover:bg-blue-500/25 dark:text-blue-200"
                    >
                      <RotateCcw className="h-3 w-3" /> Rollback
                    </button>
                  )}
                </div>
              </div>
              <div className="t-muted mt-2 font-mono text-[11px]">{act.execution_output}</div>
            </div>
          ))}
          {actions.length === 0 && (
            <p className="t-muted py-8 text-center text-xs">No response actions queued.</p>
          )}
        </div>
      </div>

      {/* Audit Log */}
      <div className="soc-card overflow-hidden rounded-xl">
        <div
          className="t-secondary px-4 py-3 text-xs font-semibold uppercase tracking-wider"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          Immutable SOAR Governance Audit Log ({auditLogs.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="soc-thead text-[11px] uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Resource</th>
                <th className="px-4 py-2.5">Outcome</th>
              </tr>
            </thead>
            <tbody className="soc-divide">
              {auditLogs.slice(0, 25).map((log) => (
                <tr key={log.audit_id}>
                  <td className="t-muted px-4 py-2 font-mono text-[11px]">
                    {fmtTime(log.timestamp)}
                  </td>
                  <td className="t-primary px-4 py-2 font-mono">{log.actor}</td>
                  <td className="t-accent px-4 py-2 font-mono">{log.action}</td>
                  <td className="t-secondary px-4 py-2 font-mono">{log.resource_id}</td>
                  <td className="px-4 py-2">
                    <Badge label={log.outcome} />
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
