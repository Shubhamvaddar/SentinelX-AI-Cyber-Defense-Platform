import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  Database,
  FileCheck2,
  Globe,
  Grid3X3,
  KeyRound,
  LayoutDashboard,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Sun,
  X,
  Zap,
} from 'lucide-react';
import { api } from './api';
import { SimulationDrawer } from './components/SimulationDrawer';
import { EndpointsPage } from './pages/EndpointsPage';
import { ForensicsPage } from './pages/ForensicsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IntelPage } from './pages/IntelPage';
import { MitrePage } from './pages/MitrePage';
import { NetworkPage } from './pages/NetworkPage';
import { OverviewPage } from './pages/OverviewPage';
import { SoarPage } from './pages/SoarPage';
import { ThreatsPage } from './pages/ThreatsPage';
import { TimelinePage } from './pages/TimelinePage';
import type {
  AlertRecord,
  AssetRecord,
  AuditLogRecord,
  ChainOfCustodyRecord,
  EvidenceArtifactRecord,
  HostMetrics,
  IOCRecord,
  IncidentRecord,
  MitreCoverageResponse,
  NavTab,
  OverviewData,
  PlaybookDefinition,
  ResponseActionRecord,
  SecurityEvent,
  ValidationMetrics,
} from './types';

interface NavGroup {
  section: string;
  items: { id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    section: 'Operations',
    items: [
      { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
      { id: 'threats', label: 'Live Threats', icon: Activity },
      { id: 'timeline', label: 'Attack Timeline', icon: Clock },
    ],
  },
  {
    section: 'Visibility & Intel',
    items: [
      { id: 'endpoints', label: 'Endpoint Security', icon: Server },
      { id: 'network', label: 'Network Monitor', icon: Globe },
      { id: 'intel', label: 'Threat Intelligence', icon: Database },
    ],
  },
  {
    section: 'Investigation & SOAR',
    items: [
      { id: 'incidents', label: 'Incident Investigation', icon: ShieldAlert },
      { id: 'soar', label: 'Automated Response', icon: Zap },
    ],
  },
  {
    section: 'Governance & DFIR',
    items: [
      { id: 'mitre', label: 'MITRE ATT&CK', icon: Grid3X3 },
      { id: 'forensics', label: 'Forensics & Assurance', icon: FileCheck2 },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('sentinelx_theme');
    return saved === 'light' ? 'light' : 'dark';
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [simDrawerOpen, setSimDrawerOpen] = useState(false);
  const [tab, setTab] = useState<NavTab>('overview');
  const [busy, setBusy] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [showKeyModal, setShowKeyModal] = useState(false);
  const [globalQuery, setGlobalQuery] = useState('');
  const [apiKeyInput, setApiKeyInput] = useState(
    () => localStorage.getItem('sentinelx_api_key') || ''
  );

  const [health, setHealth] = useState<{
    status: string;
    rules_loaded: number;
    llm_provider: string;
    llm_configured: boolean;
  } | null>(null);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [hostMetrics, setHostMetrics] = useState<HostMetrics | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [iocs, setIocs] = useState<IOCRecord[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookDefinition[]>([]);
  const [soarActions, setSoarActions] = useState<ResponseActionRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [mitre, setMitre] = useState<MitreCoverageResponse | null>(null);
  const [artifacts, setArtifacts] = useState<EvidenceArtifactRecord[]>([]);
  const [custody, setCustody] = useState<ChainOfCustodyRecord[]>([]);
  const [valMetrics, setValMetrics] = useState<ValidationMetrics | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    localStorage.setItem('sentinelx_theme', theme);
  }, [theme]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(t);
  }, [toast]);

  const refreshAll = useCallback(async () => {
    try {
      setBannerError(null);
      const [h, ov, hm, evs, al, inc, ast, iocList, pbs, acts, aud, mit, arts, coc] =
        await Promise.all([
          api.health(),
          api.overview(),
          api.hostMetrics(),
          api.events({ limit: 300 }),
          api.alerts(),
          api.incidents(),
          api.assets(),
          api.iocs(),
          api.playbooks(),
          api.soarActions(),
          api.auditLogs(),
          api.mitreCoverage(),
          api.artifacts(),
          api.custodyLogs(),
        ]);
      setHealth(h);
      setOverview(ov);
      setHostMetrics(hm);
      setEvents(evs);
      setAlerts(al);
      setIncidents(inc);
      setAssets(ast);
      setIocs(iocList);
      setPlaybooks(pbs);
      setSoarActions(acts);
      setAuditLogs(aud);
      setMitre(mit);
      setArtifacts(arts);
      setCustody(coc);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Backend connection error');
    }
  }, []);

  const refreshMetrics = useCallback(async (force = false) => {
    try {
      const m = await api.validationMetrics(force);
      setValMetrics(m);
    } catch {
      // ignore if loading
    }
  }, []);

  useEffect(() => {
    refreshAll();
    refreshMetrics(false);
  }, [refreshAll, refreshMetrics]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => {
      refreshAll();
    }, 10000);
    return () => clearInterval(id);
  }, [autoRefresh, refreshAll]);

  const handleSimulate = async (scenario: string) => {
    setBusy(true);
    try {
      await api.simulate(scenario);
      await refreshAll();
      setSimDrawerOpen(false);
      notify(`Executed lab simulation (${scenario}).`);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateCampus = async (scenario: string) => {
    setBusy(true);
    try {
      await api.simulateCampus(scenario);
      await refreshAll();
      setSimDrawerOpen(false);
      notify(`Executed IIIT Dharwad isolated .campus.lab profile (${scenario}).`);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Campus simulation failed');
    } finally {
      setBusy(false);
    }
  };

  const handleCollectHost = async () => {
    setBusy(true);
    try {
      await api.collectHost();
      await refreshAll();
      setSimDrawerOpen(false);
      notify('Collected live Fedora host metrics, FIM diffs, and SSH journal telemetry.');
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Collection failed');
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async () => {
    setBusy(true);
    try {
      await api.resetDemo();
      setSelectedIncidentId(null);
      await refreshAll();
      setSimDrawerOpen(false);
      notify('Lab telemetry & incidents reset cleanly.');
    } finally {
      setBusy(false);
    }
  };

  const handleSelectIncident = (incId: string) => {
    setSelectedIncidentId(incId);
    setGlobalQuery('');
    setTab('incidents');
  };

  const handleAlertStatus = async (alertId: string, status: AlertRecord['status']) => {
    await api.updateAlertStatus(alertId, status);
    await refreshAll();
    notify(`Alert ${alertId} updated to ${status.toUpperCase()}.`);
  };

  const saveApiKey = (e: React.FormEvent) => {
    e.preventDefault();
    if (apiKeyInput.trim()) {
      localStorage.setItem('sentinelx_api_key', apiKeyInput.trim());
    } else {
      localStorage.removeItem('sentinelx_api_key');
    }
    setShowKeyModal(false);
    refreshAll();
    notify('API authentication key settings updated.');
  };

  // Global quick search matches
  const quickMatches = useMemo(() => {
    const q = globalQuery.trim().toLowerCase();
    if (!q) return [];
    const incHits = incidents
      .filter(
        (i) =>
          i.incident_id.toLowerCase().includes(q) ||
          i.title.toLowerCase().includes(q) ||
          i.source_ips.some((ip) => ip.includes(q)) ||
          i.affected_hosts.some((h) => h.toLowerCase().includes(q))
      )
      .slice(0, 4)
      .map((i) => ({
        kind: 'Incident',
        id: i.incident_id,
        label: `${i.incident_id} — ${i.title}`,
        action: () => handleSelectIncident(i.incident_id),
      }));
    const astHits = assets
      .filter((a) => a.hostname.toLowerCase().includes(q) || a.ip_address.includes(q))
      .slice(0, 3)
      .map((a) => ({
        kind: 'Asset',
        id: a.asset_id,
        label: `${a.hostname} (${a.ip_address})`,
        action: () => {
          setGlobalQuery('');
          setTab('endpoints');
        },
      }));
    const iocHits = iocs
      .filter((x) => x.value.toLowerCase().includes(q) || x.threat_type.toLowerCase().includes(q))
      .slice(0, 3)
      .map((x) => ({
        kind: 'IOC',
        id: x.ioc_id,
        label: `${x.ioc_type.toUpperCase()}: ${x.value}`,
        action: () => {
          setGlobalQuery('');
          setTab('intel');
        },
      }));
    return [...incHits, ...astHits, ...iocHits].slice(0, 8);
  }, [globalQuery, incidents, assets, iocs]);

  const pendingApprovals = overview?.kpis.pending_approvals ?? 0;

  return (
    <div
      className="flex min-h-screen"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Collapsible Enterprise Sidebar */}
      <aside
        className={`hidden shrink-0 flex-col transition-all duration-150 lg:flex ${
          sidebarCollapsed ? 'w-17' : 'w-62'
        }`}
        style={{
          backgroundColor: 'var(--bg-sidebar)',
          borderRight: '1px solid var(--border-subtle)',
        }}
      >
        <div
          className="flex items-center justify-between px-3.5 py-3.5"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-sm">
              <Shield className="h-4.5 w-4.5" />
            </div>
            {!sidebarCollapsed && (
              <div className="truncate">
                <div className="t-primary font-display text-sm font-bold leading-tight">
                  SentinelX
                </div>
                <div className="t-muted text-[10px] font-semibold uppercase tracking-widest">
                  Cyber Defense
                </div>
              </div>
            )}
          </div>
          <button
            onClick={() => setSidebarCollapsed((c) => !c)}
            className="t-muted soc-row-hover rounded-md p-1"
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </button>
        </div>

        <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-4">
          {NAV_GROUPS.map((group) => (
            <div key={group.section} className="space-y-0.5">
              {!sidebarCollapsed && (
                <div className="t-muted px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-widest">
                  {group.section}
                </div>
              )}
              {group.items.map((item) => {
                const active = tab === item.id;
                const badgeCount =
                  item.id === 'threats'
                    ? overview?.kpis.active_alerts
                    : item.id === 'incidents'
                      ? overview?.kpis.open_incidents
                      : item.id === 'soar'
                        ? pendingApprovals
                        : undefined;
                return (
                  <button
                    key={item.id}
                    onClick={() => setTab(item.id)}
                    title={sidebarCollapsed ? item.label : undefined}
                    className={`relative flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-xs font-medium transition ${
                      active
                        ? 'bg-indigo-600/10 text-indigo-700 dark:bg-indigo-500/16 dark:text-indigo-300'
                        : 't-secondary soc-row-hover'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 truncate">
                      <item.icon className="h-4 w-4 shrink-0" />
                      {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                    </span>
                    {!sidebarCollapsed && badgeCount !== undefined && badgeCount > 0 && (
                      <span
                        className={`tabular-nums rounded-md px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                          item.id === 'soar'
                            ? 'border border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                            : 'soc-subcard t-primary'
                        }`}
                      >
                        {badgeCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {!sidebarCollapsed && (
          <div
            className="t-muted space-y-1.5 p-3.5 text-[11px]"
            style={{
              borderTop: '1px solid var(--border-subtle)',
              backgroundColor: 'var(--bg-subtle)',
            }}
          >
            <div className="flex items-center justify-between">
              <span>Control Plane</span>
              <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                {health?.status === 'healthy' ? 'HEALTHY' : 'OFFLINE'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>AI Analyst</span>
              <span className="t-accent font-mono">
                {health?.llm_configured ? health.llm_provider : 'offline-grounded'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>Sigma Rules</span>
              <span className="t-primary font-mono">{health?.rules_loaded ?? 14} loaded</span>
            </div>
          </div>
        )}
      </aside>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header
          className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 px-5 py-2.5 backdrop-blur-md"
          style={{
            backgroundColor: 'var(--bg-topbar)',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <div className="flex items-center gap-2.5">
            <h1 className="t-primary font-display text-sm font-semibold">
              {ALL_NAV_ITEMS.find((n) => n.id === tab)?.label}
            </h1>
            <span className="hidden rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-300 sm:inline-block">
              Isolated Lab
            </span>
          </div>

          {/* Global Quick Search */}
          <div className="relative hidden flex-1 max-w-sm md:block">
            <Search className="t-muted absolute left-2.5 top-2 h-3.5 w-3.5" />
            <input
              value={globalQuery}
              onChange={(e) => setGlobalQuery(e.target.value)}
              placeholder="Jump to incident, IP, host, or IOC..."
              className="soc-input w-full rounded-lg py-1.5 pl-8 pr-3 text-xs"
            />
            {quickMatches.length > 0 && (
              <div className="soc-elevated absolute left-0 right-0 top-9 z-40 rounded-xl p-1.5">
                {quickMatches.map((m) => (
                  <button
                    key={`${m.kind}-${m.id}`}
                    onClick={m.action}
                    className="soc-row-hover flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs"
                  >
                    <span className="t-primary truncate font-medium">{m.label}</span>
                    <span className="t-muted ml-2 shrink-0 font-mono text-[10px] uppercase">
                      {m.kind}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={tab}
              onChange={(e) => setTab(e.target.value as NavTab)}
              className="soc-input rounded-lg px-2.5 py-1.5 text-xs lg:hidden"
            >
              {ALL_NAV_ITEMS.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.label}
                </option>
              ))}
            </select>

            <button
              onClick={() => setSimDrawerOpen(true)}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition"
            >
              <Play className="h-3 w-3" />
              Lab Studio
            </button>

            <button
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="soc-card soc-row-hover t-secondary inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium"
              title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            >
              {theme === 'dark' ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                  <span>Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-indigo-600" />
                  <span>Dark</span>
                </>
              )}
            </button>

            <button
              onClick={() => setAutoRefresh((v) => !v)}
              className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                autoRefresh
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  : 'soc-card t-muted soc-row-hover'
              }`}
              title="Toggle 10s polling"
            >
              Live: {autoRefresh ? 'ON' : 'OFF'}
            </button>

            <button
              onClick={() => setShowKeyModal(true)}
              className="soc-card soc-row-hover t-secondary inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs"
              title="Configure X-API-Key"
            >
              <KeyRound className="h-3.5 w-3.5 text-indigo-500" />
            </button>

            <button
              onClick={refreshAll}
              disabled={busy}
              className="soc-card soc-row-hover t-secondary inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs"
              title="Refresh Data"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1600px] flex-1 p-5 md:p-6">
          {bannerError && (
            <div className="mb-4 flex items-center justify-between rounded-xl border border-rose-300 bg-rose-50 px-4 py-2.5 text-xs text-rose-800 dark:border-rose-500/40 dark:bg-rose-500/15 dark:text-rose-200">
              <span>
                <strong>Control Plane Notice:</strong> {bannerError}
              </span>
              <button onClick={() => setBannerError(null)} className="font-semibold hover:underline">
                Dismiss
              </button>
            </div>
          )}

          {tab === 'overview' && (
            <OverviewPage
              overview={overview}
              hostMetrics={hostMetrics}
              events={events}
              alerts={alerts}
              incidents={incidents}
              assets={assets}
              mitre={mitre}
              valMetrics={valMetrics}
              onOpenSimDrawer={() => setSimDrawerOpen(true)}
              onSelectIncident={handleSelectIncident}
              onNavigate={setTab}
            />
          )}
          {tab === 'threats' && (
            <ThreatsPage
              alerts={alerts}
              onUpdateStatus={handleAlertStatus}
              onSelectIncident={handleSelectIncident}
            />
          )}
          {tab === 'timeline' && (
            <TimelinePage incidents={incidents} onSelectIncident={handleSelectIncident} />
          )}
          {tab === 'endpoints' && (
            <EndpointsPage
              assets={assets}
              onRefresh={refreshAll}
              onCollectHost={handleCollectHost}
            />
          )}
          {tab === 'network' && <NetworkPage />}
          {tab === 'intel' && <IntelPage iocs={iocs} onRefresh={refreshAll} />}
          {tab === 'incidents' && (
            <IncidentsPage
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          )}
          {tab === 'soar' && (
            <SoarPage
              playbooks={playbooks}
              actions={soarActions}
              auditLogs={auditLogs}
              onRefresh={refreshAll}
              onNotify={notify}
            />
          )}
          {tab === 'mitre' && <MitrePage coverage={mitre} />}
          {tab === 'forensics' && (
            <ForensicsPage
              artifacts={artifacts}
              custody={custody}
              metrics={valMetrics}
              onRefresh={refreshAll}
              onRefreshMetrics={refreshMetrics}
              onNotify={notify}
            />
          )}
        </main>
      </div>

      {/* Simulation Slide-Over Drawer */}
      <SimulationDrawer
        open={simDrawerOpen}
        busy={busy}
        onClose={() => setSimDrawerOpen(false)}
        onSimulate={handleSimulate}
        onSimulateCampus={handleSimulateCampus}
        onCollectHost={handleCollectHost}
        onReset={handleReset}
      />

      {/* Toast */}
      {toast && (
        <div className="soc-elevated fixed bottom-5 right-5 z-50 flex items-center gap-2.5 rounded-xl px-4 py-3 text-xs t-primary">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="t-muted ml-2 hover:opacity-80">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* API Key Modal */}
      {showKeyModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
          onClick={() => setShowKeyModal(false)}
        >
          <form
            onSubmit={saveApiKey}
            onClick={(e) => e.stopPropagation()}
            className="soc-elevated w-full max-w-md space-y-4 rounded-xl p-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="t-primary text-sm font-semibold">API Authentication Configuration</h3>
              <button
                type="button"
                onClick={() => setShowKeyModal(false)}
                className="t-muted hover:opacity-80"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="t-muted text-xs">
              Set the <code>X-API-Key</code> header when running with{' '}
              <code>SENTINELX_ALLOW_UNAUTHENTICATED_DEMO=false</code>.
            </p>
            <input
              type="password"
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder="sentinelx-lab-analyst-key"
              className="soc-input w-full rounded-lg px-3 py-2 font-mono text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowKeyModal(false)}
                className="soc-subcard soc-row-hover t-secondary rounded-lg px-3 py-1.5 text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn-primary rounded-lg px-3.5 py-1.5 text-xs font-semibold"
              >
                Save Key
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

export default App;
