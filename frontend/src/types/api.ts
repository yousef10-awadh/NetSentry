export interface AuthUser {
  id: string;
  email: string;
  display_name: string;
  is_active: boolean;
  roles: string[];
  permissions: string[];
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
}

export interface HealthReady {
  status: string;
  checks?: {
    database?: string;
    redis?: string;
  };
}

export interface ScannerEngine {
  name: string;
  available: boolean;
  description: string;
  details?: string | null;
}

export interface Network {
  id: string;
  name: string;
  cidr: string;
  description?: string | null;
  is_active: boolean;
  created_at: string;
  updated_at?: string | null;
}

export interface AssetPort {
  id: string;
  protocol: string;
  port: number;
  state: string;
  service_name?: string | null;
  first_observed_at?: string | null;
  last_observed_at?: string | null;
  last_opened_at?: string | null;
}

export interface Asset {
  id: string;
  network_id: string;
  ip_address: string;
  hostname?: string | null;
  mac_address?: string | null;
  status: "active" | "inactive" | "unknown";
  first_seen?: string | null;
  last_seen?: string | null;
  created_at: string;
  updated_at?: string | null;
  ports?: AssetPort[];
}

export interface ScanJob {
  id: string;
  network_id: string;
  scan_type: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  ports: number[];
  total_targets: number;
  attempted_connections: number;
  discovered_hosts: number;
  open_ports_count: number;
  attempts: number;
  cancel_requested: boolean;
  heartbeat_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  error_message?: string | null;
  created_at: string;
}

export interface SecurityEvent {
  id: string;
  network_id: string;
  asset_id?: string | null;
  scan_job_id?: string | null;
  event_type: string;
  severity: string;
  title: string;
  description?: string | null;
  details?: Record<string, unknown> | null;
  acknowledged: boolean;
  acknowledged_at?: string | null;
  occurred_at?: string | null;
  created_at: string;
}

export interface AlertRule {
  id: string;
  name: string;
  description?: string | null;
  event_type: string;
  min_severity: string;
  target_port?: number | null;
  alert_severity: string;
  notification_channel: string;
  webhook_url?: string | null;
  is_enabled: boolean;
  created_at: string;
  updated_at?: string | null;
}

export interface AlertItem {
  id: string;
  rule_id?: string | null;
  event_id?: string | null;
  network_id: string;
  asset_id?: string | null;
  severity: string;
  status: string;
  title: string;
  message?: string | null;
  notification_status?: string;
  resolution_note?: string | null;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  created_at: string;
  updated_at?: string | null;
}

export interface UserItem {
  id: string;
  email: string;
  display_name: string;
  is_active: boolean;
  roles: string[];
  created_at: string;
  updated_at?: string | null;
}

export interface RoleItem {
  id: string;
  name: string;
  description?: string | null;
  permissions: string[];
}

export interface AuditLog {
  id: string;
  actor_user_id?: string | null;
  action: string;
  resource_type?: string | null;
  resource_id?: string | null;
  outcome: string;
  ip_address?: string | null;
  user_agent?: string | null;
  details?: Record<string, unknown> | null;
  created_at: string;
}

export interface UserPresenceItem {
  is_online: boolean;
  active_sessions: number;
  last_activity_at?: string | null;
}

export interface AutoScanConfig {
  network_id: string;
  enabled: boolean;
  interval_minutes: number;
  scan_type: string;
  ports: number[];
  last_triggered_at?: string | null;
  next_run_at?: string | null;
}

export interface WeaknessFinding {
  id: string;
  asset_id: string;
  ip_address: string;
  hostname?: string | null;
  port?: number | null;
  protocol: string;
  service_name: string;
  category: string;
  severity: string;
  confidence: string;
  title: string;
  evidence: string;
  impact: string;
  remediation: string;
}

export interface CVEMatch {
  id: string;
  cve_id: string;
  cvss: number;
  epss_score?: number | null;
  epss_percentile?: number | null;
  severity: string;
  asset_id: string;
  ip_address: string;
  hostname?: string | null;
  port: number;
  protocol: string;
  product: string;
  detected_version: string;
  confidence: string;
  evidence: string;
  summary: string;
  caveat: string;
  remediation: string;
  source: string;
}

export interface NetworkAssessment {
  network_id: string;
  network_name: string;
  network_cidr: string;
  assessment_type: string;
  completed_scans_count: number;
  assessed_at: string;
  last_scan_at?: string | null;
  coverage_note: string;
  summary: {
    total_assets: number;
    total_open_ports: number;
    total_findings: number;
    critical_findings: number;
    high_findings: number;
    medium_findings: number;
    low_findings: number;
    potential_cves_count: number;
    risk_score: number;
  };
  findings: WeaknessFinding[];
  cve_matches: CVEMatch[];
}

export interface AIBriefResponse {
  network_id: string;
  language: string;
  source: string;
  model: string;
  generated_at: string;
  disclaimer: string;
  summary_text: string;
}

export interface IngestedLog {
  id: string;
  received_at: string;
  source_host: string;
  source_ip?: string | null;
  facility: string;
  category: string;
  severity: string;
  summary: string;
  raw_message: string;
  correlated_asset_id?: string | null;
}

export interface ScanHistoryItem extends ScanJob {
  network_name?: string | null;
  network_cidr?: string | null;
}
