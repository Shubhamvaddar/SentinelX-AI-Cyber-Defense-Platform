export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type NavTab =
  | 'overview'
  | 'threats'
  | 'timeline'
  | 'endpoints'
  | 'network'
  | 'intel'
  | 'incidents'
  | 'soar'
  | 'mitre'
  | 'forensics';

export interface SecurityEvent {
  event_id: string;
  timestamp: string;
  source: string;
  host: string;
  source_ip?: string | null;
  dest_ip?: string | null;
  dest_port?: number | null;
  protocol?: string | null;
  username?: string | null;
  process_name?: string | null;
  parent_process?: string | null;
  command_line?: string | null;
  file_path?: string | null;
  file_hash?: string | null;
  domain?: string | null;
  url?: string | null;
  event_type: string;
  severity: number;
  status: string;
  raw_log: string;
  tags: string[];
  metadata: Record<string, unknown>;
}

export interface MatchedIOC {
  ioc_id: string;
  ioc_type: string;
  value: string;
  threat_type: string;
  confidence: number;
  severity: string;
  source: string;
}

export interface AlertRecord {
  alert_id: string;
  rule_id: string;
  rule_name: string;
  title: string;
  description: string;
  severity: Severity;
  severity_score: number;
  confidence: number;
  status: 'open' | 'acknowledged' | 'false_positive' | 'resolved';
  host: string;
  source_ip?: string | null;
  username?: string | null;
  source: string;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  hit_count: number;
  event_ids: string[];
  matched_iocs: MatchedIOC[];
  incident_id?: string | null;
  first_seen: string;
  last_seen: string;
  detection_latency_ms: number;
  details: Record<string, unknown>;
}

export interface RiskBreakdown {
  total_score: number;
  severity_label: Severity;
  base_severity_points: number;
  asset_criticality_points: number;
  confidence_frequency_points: number;
  threat_intel_points: number;
  correlation_chain_points: number;
  false_positive_penalty: number;
  explanation: string[];
}

export interface TimelineEntry {
  timestamp: string;
  stage: string;
  rule_id: string;
  alert_id: string;
  summary: string;
  source_ip?: string | null;
  host: string;
}

export interface IncidentRecord {
  incident_id: string;
  title: string;
  category: string;
  status: 'new' | 'investigating' | 'contained' | 'resolved' | 'closed';
  severity: Severity;
  risk_score: number;
  confidence: number;
  affected_hosts: string[];
  source_ips: string[];
  usernames: string[];
  mitre_techniques: string[];
  mitre_tactics: string[];
  alert_ids: string[];
  event_ids: string[];
  matched_iocs: MatchedIOC[];
  risk_breakdown?: RiskBreakdown | null;
  is_multi_stage: boolean;
  timeline: TimelineEntry[];
  notes: { timestamp: string; author: string; content: string }[];
  created_at: string;
  updated_at: string;
}

export interface AssetRecord {
  asset_id: string;
  hostname: string;
  ip_address: string;
  mac_address?: string | null;
  os_type: string;
  role: string;
  criticality: number;
  open_ports: number[];
  services: string[];
  status: 'online' | 'isolated' | 'offline' | 'unknown';
  is_authorized: boolean;
  metadata: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export interface IOCRecord {
  ioc_id: string;
  ioc_type: 'ip' | 'domain' | 'hash' | 'url';
  value: string;
  threat_type: string;
  source: string;
  confidence: number;
  severity: Severity;
  ttl_days: number;
  expires_at: string;
  tags: string[];
  is_allowlisted: boolean;
  description: string;
  created_at: string;
  is_expired: boolean;
}

export interface AIInvestigationReport {
  investigation_id: string;
  incident_id: string;
  created_at: string;
  analysis_mode: 'cloud_llm' | 'offline_grounded';
  provider_used: string;
  incident_type: string;
  severity: string;
  confidence: number;
  mitre_techniques: string[];
  affected_assets: string[];
  summary: string;
  confirmed_facts: { statement: string; evidence_ids: string[] }[];
  hypotheses: { hypothesis: string; rationale: string; confidence: number }[];
  uncertainty_notes: string[];
  cited_evidence_ids: string[];
  hallucinated_ids_filtered: string[];
  recommended_actions: {
    action_id: string;
    playbook_id?: string | null;
    description: string;
    rationale: string;
    requires_human_approval: boolean;
  }[];
  prompt_injection_detected: boolean;
  prompt_injection_findings: {
    event_id: string;
    field: string;
    patterns: string[];
    excerpt: string;
  }[];
  requires_human_approval: boolean;
}

export interface PlaybookDefinition {
  playbook_id: string;
  name: string;
  action_type: string;
  requires_approval: boolean;
  target_type: string;
  description: string;
  rollback_supported: boolean;
}

export interface ResponseActionRecord {
  action_id: string;
  playbook_id: string;
  playbook_name: string;
  action_type: string;
  incident_id?: string | null;
  target: string;
  requires_approval: boolean;
  status: 'pending_approval' | 'approved' | 'executed' | 'rejected' | 'rolled_back' | 'blocked_by_policy';
  execution_mode: string;
  requested_by: string;
  approved_by?: string | null;
  justification: string;
  execution_output: string;
  rollback_command: string;
  created_at: string;
  updated_at: string;
}

export interface AuditLogRecord {
  audit_id: string;
  timestamp: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  details: Record<string, unknown>;
}

export interface EvidenceArtifactRecord {
  evidence_id: string;
  incident_id: string;
  artifact_name: string;
  artifact_type: string;
  storage_path: string;
  sha256_hash: string;
  size_bytes: number;
  integrity_status: 'INTACT' | 'TAMPERED' | 'MISSING';
  collected_by: string;
  created_at: string;
  last_verified_at: string;
}

export interface ChainOfCustodyRecord {
  custody_id: string;
  evidence_id: string;
  incident_id: string;
  action: string;
  actor: string;
  sha256_at_event: string;
  notes: string;
  timestamp: string;
}

export interface MitreCoverageResponse {
  total_catalog_techniques: number;
  covered_techniques: number;
  coverage_percent: number;
  tactics: {
    tactic: string;
    techniques: {
      technique_id: string;
      name: string;
      tactic: string;
      description: string;
      covered: boolean;
      rules: { rule_id: string; title: string; severity: string }[];
      alert_count: number;
      total_hits: number;
    }[];
  }[];
}

export interface OverviewData {
  kpis: {
    total_events: number;
    active_alerts: number;
    open_incidents: number;
    total_incidents: number;
    monitored_assets: number;
    isolated_assets: number;
    active_iocs: number;
    pending_approvals: number;
    preserved_evidence: number;
    mean_risk_score: number;
    rules_loaded: number;
  };
  alert_severity_distribution: Record<Severity, number>;
  events_by_source: { source: string; count: number }[];
  top_triggered_rules: { rule_id: string; rule_name: string; severity: Severity; hits: number }[];
  host_risk_scores: { host: string; risk_score: number }[];
}

export interface HostMetrics {
  hostname: string;
  cpu_percent: number;
  cpu_count: number;
  memory_percent: number;
  memory_used_gb: number;
  memory_total_gb: number;
  disk_percent: number;
  disk_free_gb: number;
  listening_ports: number[];
  process_count: number;
  timestamp: string;
}

export interface ValidationMetrics {
  scenarios_total: number;
  scenarios_detected: number;
  detection_rate: number;
  benign_events_tested: number;
  false_positives: number;
  false_positive_rate: number;
  precision: number;
  recall: number;
  f1_score: number;
  median_detection_latency_ms: number;
  p95_detection_latency_ms: number;
  total_events_benchmarked: number;
  ingestion_throughput_eps: number;
  correlation_accuracy: number;
  soar_response_succeeded: boolean;
  soar_response_latency_ms: number;
  dfir_integrity_verified: boolean;
  process_rss_mb: number;
  scenario_breakdown: {
    scenario: string;
    events: number;
    detected: boolean;
    alerts_count: number;
    rules_triggered: string[];
    incidents_count: number;
    is_multi_stage: boolean;
    processing_ms: number;
  }[];
}
