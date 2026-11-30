import type {
  AIInvestigationReport,
  AlertRecord,
  AssetRecord,
  AuditLogRecord,
  ChainOfCustodyRecord,
  EvidenceArtifactRecord,
  HostMetrics,
  IOCRecord,
  IncidentRecord,
  MitreCoverageResponse,
  OverviewData,
  PlaybookDefinition,
  ResponseActionRecord,
  SecurityEvent,
  ValidationMetrics,
} from './types';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const apiKey = localStorage.getItem('sentinelx_api_key');
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }

  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || msg;
    } catch {
      // ignore parse failure
    }
    throw new Error(msg);
  }
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return res.json() as Promise<T>;
  }
  return res.text() as unknown as T;
}

export const api = {
  health: () => request<{ status: string; rules_loaded: number; llm_provider: string; llm_configured: boolean }>('/api/system/health'),
  overview: () => request<OverviewData>('/api/system/overview'),
  hostMetrics: () => request<HostMetrics>('/api/system/host-metrics'),
  collectHost: () => request<Record<string, unknown>>('/api/system/collect-host', { method: 'POST' }),
  simulate: (scenario = 'all') =>
    request<{ executed: unknown[] }>('/api/system/simulate', {
      method: 'POST',
      body: JSON.stringify({ scenario }),
    }),
  simulateCampus: (scenario = 'all') =>
    request<{ profile: string; executed: unknown[] }>('/api/system/simulate-campus', {
      method: 'POST',
      body: JSON.stringify({ scenario }),
    }),
  resetDemo: () => request<{ status: string }>('/api/system/reset-demo', { method: 'POST' }),
  validationMetrics: (refresh = false) =>
    request<ValidationMetrics>(`/api/system/validation-metrics?refresh=${refresh}`),

  events: (params?: { source?: string; search?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.source) q.set('source', params.source);
    if (params?.search) q.set('search', params.search);
    if (params?.limit) q.set('limit', String(params.limit));
    return request<SecurityEvent[]>(`/api/events?${q.toString()}`);
  },

  alerts: (params?: { severity?: string; status?: string }) => {
    const q = new URLSearchParams();
    if (params?.severity) q.set('severity', params.severity);
    if (params?.status) q.set('status', params.status);
    return request<AlertRecord[]>(`/api/alerts?${q.toString()}`);
  },
  updateAlertStatus: (alertId: string, status: AlertRecord['status']) =>
    request<AlertRecord>(`/api/alerts/${alertId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  incidents: () => request<IncidentRecord[]>('/api/incidents'),
  incidentDetail: (incidentId: string) =>
    request<{
      incident: IncidentRecord;
      alerts: AlertRecord[];
      events: SecurityEvent[];
      ai_investigations: AIInvestigationReport[];
      response_actions: ResponseActionRecord[];
      evidence_artifacts: EvidenceArtifactRecord[];
    }>(`/api/incidents/${incidentId}`),
  updateIncidentStatus: (incidentId: string, status: IncidentRecord['status'], note?: string) =>
    request<IncidentRecord>(`/api/incidents/${incidentId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, note }),
    }),
  addIncidentNote: (incidentId: string, content: string, author = 'soc-analyst') =>
    request<IncidentRecord>(`/api/incidents/${incidentId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ author, content }),
    }),

  assets: () => request<AssetRecord[]>('/api/assets'),
  upsertAsset: (payload: Partial<AssetRecord>) =>
    request<AssetRecord>('/api/assets', { method: 'POST', body: JSON.stringify(payload) }),
  scanAssets: (subnet_cidr: string, use_nmap = false) =>
    request<Record<string, unknown>>('/api/assets/scan', {
      method: 'POST',
      body: JSON.stringify({ subnet_cidr, use_nmap }),
    }),

  iocs: () => request<IOCRecord[]>('/api/intel/iocs'),
  createIoc: (payload: Record<string, unknown>) =>
    request<IOCRecord>('/api/intel/iocs', { method: 'POST', body: JSON.stringify(payload) }),
  lookupIoc: (value: string) =>
    request<{ query: string; matched: boolean; results: IOCRecord[] }>(
      `/api/intel/lookup?value=${encodeURIComponent(value)}`
    ),
  deleteIoc: (iocId: string) =>
    request<{ deleted: boolean }>(`/api/intel/iocs/${iocId}`, { method: 'DELETE' }),
  purgeExpiredIocs: () => request<{ purged_count: number }>('/api/intel/purge-expired', { method: 'POST' }),

  investigateIncident: (incidentId: string, analyst_question?: string, prefer_cloud_llm = true) =>
    request<AIInvestigationReport>(`/api/ai/investigate/${incidentId}`, {
      method: 'POST',
      body: JSON.stringify({ analyst_question, prefer_cloud_llm }),
    }),

  playbooks: () => request<PlaybookDefinition[]>('/api/soar/playbooks'),
  soarActions: () => request<ResponseActionRecord[]>('/api/soar/actions'),
  requestSoarAction: (payload: {
    playbook_id: string;
    incident_id?: string;
    target: string;
    justification: string;
  }) => request<ResponseActionRecord>('/api/soar/actions', { method: 'POST', body: JSON.stringify(payload) }),
  decideSoarAction: (actionId: string, approved: boolean, comment = '') =>
    request<ResponseActionRecord>(`/api/soar/actions/${actionId}/decide`, {
      method: 'POST',
      body: JSON.stringify({ approver: 'soc-lead', approved, comment }),
    }),
  rollbackSoarAction: (actionId: string) =>
    request<ResponseActionRecord>(`/api/soar/actions/${actionId}/rollback`, { method: 'POST' }),
  auditLogs: () => request<AuditLogRecord[]>('/api/soar/audit-logs'),

  mitreCoverage: () => request<MitreCoverageResponse>('/api/mitre/coverage'),

  captureEvidence: (incident_id: string, notes = 'Analyst DFIR capture') =>
    request<EvidenceArtifactRecord>('/api/dfir/capture', {
      method: 'POST',
      body: JSON.stringify({ incident_id, collected_by: 'soc-analyst', notes }),
    }),
  artifacts: () => request<EvidenceArtifactRecord[]>('/api/dfir/artifacts'),
  verifyEvidence: (evidenceId: string) =>
    request<{
      evidence_id: string;
      expected_sha256: string;
      computed_sha256: string | null;
      status: 'INTACT' | 'TAMPERED' | 'MISSING';
      verified_at: string;
      details: string;
    }>(`/api/dfir/verify/${evidenceId}`, { method: 'POST' }),
  custodyLogs: () => request<ChainOfCustodyRecord[]>('/api/dfir/custody'),
  exportIncidentReport: (incidentId: string) => request<string>(`/api/dfir/report/${incidentId}`),
};
