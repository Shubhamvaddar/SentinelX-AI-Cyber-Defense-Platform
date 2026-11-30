import React, { useState } from 'react';
import { Building2, Cpu, Play, RotateCcw, Terminal, X } from 'lucide-react';

interface Props {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onSimulate: (scenario: string) => void;
  onSimulateCampus: (scenario: string) => void;
  onCollectHost: () => void;
  onReset: () => void;
}

const SCENARIO_BUTTONS = [
  { id: 'A_ssh_brute_force', label: 'A · SSH Brute Force', tag: 'T1110.001' },
  { id: 'B_network_recon', label: 'B · Port Scan Recon', tag: 'T1046' },
  { id: 'C_suspicious_powershell', label: 'C · Sysmon PowerShell', tag: 'T1059.001' },
  { id: 'D_file_integrity_violation', label: 'D · Critical FIM Change', tag: 'T1565.001' },
  { id: 'E_suspicious_dns', label: 'E · DGA / DNS Tunnel', tag: 'T1071.004' },
  { id: 'F_multi_stage_killchain', label: 'F · Multi-Stage Chain', tag: 'KILL CHAIN' },
  { id: 'G_web_sqli', label: 'G · Web SQLi Probe', tag: 'T1190' },
  { id: 'H_cloud_iam', label: 'H · Cloud IAM Escalation', tag: 'T1078.004' },
];

const CAMPUS_SCENARIOS = [
  { id: 'CAMPUS_A_portal_sqli', label: 'Campus A · Portal Recon & SQLi', tag: '10.20.10.10' },
  { id: 'CAMPUS_B_gpu_cryptominer', label: 'Campus B · GPU SSH + Cryptominer', tag: 'T1496' },
  { id: 'CAMPUS_C_typosquat_phish', label: 'Campus C · Institutional Phish DNS', tag: 'T1566.002' },
  { id: 'CAMPUS_D_sso_priv_esc', label: 'Campus D · SSO Un-MFA + Priv Esc', tag: 'T1548.003' },
];

export const SimulationDrawer: React.FC<Props> = ({
  open,
  busy,
  onClose,
  onSimulate,
  onSimulateCampus,
  onCollectHost,
  onReset,
}) => {
  const [mode, setMode] = useState<'enterprise' | 'campus'>('enterprise');

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="soc-elevated flex h-full w-full max-w-md flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-5 py-4"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <div>
            <h3 className="t-primary text-sm font-semibold">Lab Simulation &amp; Telemetry Studio</h3>
            <p className="t-muted text-[11px]">
              Authorized offline replay &amp; Fedora sensor triggers
            </p>
          </div>
          <button onClick={onClose} className="t-muted soc-row-hover rounded-lg p-1.5">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {/* Live Host Sensor */}
          <div className="soc-subcard space-y-2.5 rounded-xl p-3.5">
            <div className="t-secondary text-xs font-semibold">Live Host Telemetry Sensor</div>
            <p className="t-muted text-[11px]">
              Capture live CPU/RAM/ports, SHA-256 FIM baseline diffs, and sshd journal logs from your Fedora workstation.
            </p>
            <button
              onClick={onCollectHost}
              disabled={busy}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/12 px-3 py-2 text-xs font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300 disabled:opacity-50"
            >
              <Cpu className="h-3.5 w-3.5" />
              Collect Live Fedora Telemetry
            </button>
          </div>

          {/* Profile Switcher */}
          <div className="space-y-3">
            <div className="soc-subcard grid grid-cols-2 rounded-lg p-1 text-xs">
              <button
                onClick={() => setMode('enterprise')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 font-medium transition ${
                  mode === 'enterprise'
                    ? 'soc-card t-accent font-semibold'
                    : 't-muted hover:opacity-80'
                }`}
              >
                <Terminal className="h-3.5 w-3.5" />
                Lab Suite (A–H)
              </button>
              <button
                onClick={() => setMode('campus')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 font-medium transition ${
                  mode === 'campus'
                    ? 'soc-card t-accent font-semibold'
                    : 't-muted hover:opacity-80'
                }`}
              >
                <Building2 className="h-3.5 w-3.5" />
                IIIT Dharwad Mirror
              </button>
            </div>

            <button
              onClick={() => (mode === 'enterprise' ? onSimulate('all') : onSimulateCampus('all'))}
              disabled={busy}
              className="btn-primary inline-flex w-full items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {mode === 'enterprise' ? 'Replay All Lab Scenarios (A–H)' : 'Replay Campus SOC Suite'}
            </button>

            <div className="space-y-2">
              {(mode === 'enterprise' ? SCENARIO_BUTTONS : CAMPUS_SCENARIOS).map((sc) => (
                <button
                  key={sc.id}
                  onClick={() =>
                    mode === 'enterprise' ? onSimulate(sc.id) : onSimulateCampus(sc.id)
                  }
                  disabled={busy}
                  className="soc-subcard soc-row-hover flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left transition hover:border-indigo-500/40 disabled:opacity-50"
                >
                  <span className="t-primary text-xs font-medium">{sc.label}</span>
                  <span className="soc-card t-muted rounded px-1.5 py-0.5 font-mono text-[10px]">
                    {sc.tag}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div
          className="p-4"
          style={{ borderTop: '1px solid var(--border-subtle)' }}
        >
          <button
            onClick={onReset}
            disabled={busy}
            className="soc-subcard soc-row-hover inline-flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium text-rose-600 dark:text-rose-400"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset All Lab Telemetry &amp; Incidents
          </button>
        </div>
      </div>
    </div>
  );
};
