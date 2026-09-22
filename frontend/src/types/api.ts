/**
 * API Type Definitions
 * 
 * This module defines TypeScript interfaces and types for all API responses.
 * TypeScript interfaces provide:
 * - Compile-time type checking
 * - IDE autocomplete support
 * - Self-documenting code
 * - Refactoring safety
 * 
 * These types match the backend API response structures,
 * ensuring the frontend and backend stay in sync.
 */

import { AxiosError } from 'axios'
import toast from 'react-hot-toast'

/**
 * Generic API Response Wrapper
 * 
 * All successful API responses follow this structure.
 * 
 * @template T - The type of data being returned
 * 
 * Example:
 * ```ts
 * interface User {
 *   id: string
 *   name: string
 * }
 * 
 * const response: ApiResponse<User> = await api.get('/api/user/1')
 * // response.data.name is typed as string
 * ```
 */
export interface ApiResponse<T> {
  data: T                    // The actual response data
  message: string            // Human-readable message
  status: 'success' | 'error' // Response status
}

/**
 * Paginated Response for List Endpoints
 * 
 * Used for endpoints that return lists with pagination.
 * Common pattern for tables, lists, and feeds.
 * 
 * @template T - The type of items in the data array
 * 
 * Pagination Logic:
 * - total: Total number of items across all pages
 * - page: Current page number (1-indexed)
 * - per_page: Items per page
 * - total_pages: Total number of pages
 * 
 * Example:
 * ```ts
 * const response: PaginatedResponse<Incident> = await api.get('/api/incidents?page=1')
 * const hasNextPage = response.page < response.total_pages
 * ```
 */
export interface PaginatedResponse<T> {
  data: T[]                 // Array of items for current page
  total: number             // Total items across all pages
  page: number              // Current page (1-indexed)
  per_page: number          // Items per page
  total_pages: number       // Total number of pages
}

/**
 * Security Incident
 * 
 * Represents a security incident in the system.
 * Incidents are the primary objects for SOC workflow.
 * 
 * Workflow:
 * 1. New incident created (status: 'new')
 * 2. Analyst investigates (status: 'investigating')
 * 3. Issue resolved (status: 'resolved')
 * 4. Incident closed (status: 'closed')
 * 
 * Severity levels determine response priority:
 * - low: Minor issues, low risk
 * - medium: Notable issues, moderate risk
 * - high: Significant issues, high risk
 * - critical: Urgent issues, immediate attention required
 */
export interface Incident {
  id: string                               // Unique identifier (UUID)
  title: string                            // Brief description of the incident
  description: string                      // Detailed description
  severity: 'low' | 'medium' | 'high' | 'critical'  // Impact level
  status: 'new' | 'investigating' | 'resolved' | 'closed'  // Workflow state
  assigned_to?: string                     // Assigned analyst (optional)
  created_at: string                       // ISO timestamp of creation
  updated_at: string                       // ISO timestamp of last update
  evidence_count: number                   // Number of evidence items
  timeline_count: number                   // Number of timeline entries
  priority: 'low' | 'medium' | 'high' | 'urgent'  // Response priority
  sla_due_at?: string                      // SLA deadline timestamp
  sla_status?: 'on_track' | 'at_risk' | 'breached'  // SLA tracking status
  category?: string                        // Incident category (malware, phishing, etc.)
}

/**
 * Log Entry
 * 
 * Represents a single log entry from SIEM.
 * Logs are the raw data source for security analysis.
 * 
 * Sources can include:
 * - firewall: Network firewall logs
 * - ids: Intrusion detection system alerts
 * - webserver: Web server access/error logs
 * - auth: Authentication system logs
 * - dns: DNS query logs
 * 
 * Severity levels:
 * - debug: Development/debugging info
 * - info: Normal operational messages
 * - warning: Potential issues
 * - error: Errors requiring attention
 * - critical: Critical failures/security events
 */
export interface LogEntry {
  id: string                                          // Unique identifier
  timestamp: string                                    // When the event occurred
  source: string                                       // Where the log came from
  level: 'debug' | 'info' | 'warning' | 'error' | 'critical'  // Severity
  message: string                                      // Log message content
  category: string                                     // Log category (network, auth, etc.)
  source_ip?: string                                   // Source IP address (if applicable)
  ip_address?: string                                  // Backend field name for IP
  user?: string                                        // Associated username (if applicable)
  raw_log?: string                                     // Original raw log (for forensics)
}

/**
 * Security Alert
 * 
 * Generated by detection ruleswhen suspicious activity is found.
 * Alerts are created from SIEM logs that match detection rules.
 * 
 * Workflow:
 * 1. Alert generated (status: 'new')
 * 2. Analyst acknowledges (status: 'acknowledged')
 * 3. Issue resolved (status: 'resolved')
 * 
 * Alerts can be promoted to Incidents for more formal tracking.
 */
export interface Alert {
  id: string                               // Unique identifier
  title: string                            // Alert title/name
  description: string                      // Detailed description
  severity: 'low' | 'medium' | 'high' | 'critical'  // Priority level
  status: 'new' | 'acknowledged' | 'resolved'       // Workflow state
  source: string                           // Alert source/rule
  created_at: string                       // When alert was generated
  rule_id?: string                         // Detection rule ID (optional)
}

/**
 * Network Flow
 * 
 * Represents a network connection/session.
 * Used for traffic analysis and anomaly detection.
 * 
 * Captures the "five-tuple":
 * - Source IP and port
 * - Destination IP and port
 * - Protocol
 * 
 * Plus metadata:
 * - Bytes transferred
 * - Packet count
 * - Duration
 * - TCP flags
 */
export interface NetworkFlow {
  id: string                    // Unique identifier
  timestamp: string             // When the flow occurred
  source_ip: string             // Source IP address
  source_port: number           // Source port number
  destination_ip: string        // Destination IP address
  destination_port: number      // Destination port number
  protocol: string              // Protocol (TCP, UDP, ICMP, etc.)
  bytes: number                // Total bytes transferred
  packets: number              // Total packets in flow
  duration: number             // Duration in seconds
  flags?: string[]             // TCP flags (SYN, ACK, FIN, etc.)
}

/**
 * Vulnerability Finding
 * 
 * Results from vulnerability scans.
 * Linked to CVEs and includes severity scoring.
 * 
 * CVSS Score Range:
 * - 0.0-3.9: Low
 * - 4.0-6.9: Medium
 * - 7.0-8.9: High
 * - 9.0-10.0: Critical
 */
export interface Vulnerability {
  id: string                                        // Unique identifier
  name: string                                      // Vulnerability name
  description: string                               // Detailed description
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'  // Severity level
  cve?: string                                      // CVE identifier (e.g., CVE-2024-1234)
  cvss_score?: number                               // CVSS score (0-10)
  host: string                                      // Affected host
  port?: number                                     // Affected port (optional)
  service?: string                                  // Affected service (optional)
  status: 'open' | 'in_review' | 'analyzed' | 'fixed' | 'ignored' | 'resolved'  // Remediation status
  false_positive?: boolean
  analyst?: string
  analyst_notes?: string
  analyzed_at?: string
  forwarded_to_augur?: boolean
  augur_forwarded_at?: string
  discovered_at: string                            // When it was found
}

export interface VulnAnalyzeRequest {
  status: string
  analyst: string
  notes: string
}

/**
 * Threat Intelligence Entry
 * 
 * An Indicator of Compromise (IOC) from threat feeds.
 * Used to correlate with internal events for detection.
 * 
 * Types of IOCs:
 * - ip: Malicious IP addresses
 * - domain: Malicious domains
 * - hash: File hashes (MD5, SHA1, SHA256)
 * - url: Malicious URLs
 * - email: Sender email addresses
 */
export interface ThreatIntelEntry {
  id: string                                  // Unique identifier
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email'  // IOC type
  value: string                               // The IOC value (IP, domain, etc.)
  threat_type: string                         // Type of threat (malware, phishing, etc.)
  confidence: number                          // Confidence score (0-100)
  source: string                              // Threat feed source
  first_seen: string                          // First appearance date
  last_seen: string                           // Last appearance date
  tags: string[]                              // Associated tags
  details?: Record<string, unknown>           // Additional metadata (optional)
}

/**
 * Incident Response Playbook
 * 
 * A predefined set of steps for responding to incidents.
 * Playbooks standardize incident response procedures.
 * 
 * Trigger Types:
 * - manual: Started by analyst
 * - alert: Started automatically when alert fires
 * - schedule: Started on a schedule (e.g., daily scan)
 */
export interface Playbook {
  id: string                                   // Unique identifier
  name: string                                // Playbook name
  description: string                          // What it does
  version?: string
  trigger_type: 'manual' | 'alert' | 'schedule'  // How it's triggered
  trigger_conditions?: Record<string, unknown> // Condition for auto-trigger
  trigger_condition?: string
  tags?: string[]
  variables?: Record<string, unknown>
  enabled?: boolean
  steps?: PlaybookStep[]                       // Steps to execute (fetched per playbook)
  created_at: string                           // Creation timestamp
  updated_at: string                           // Last update timestamp
}

/**
 * Playbook Step
 * 
 * Individual step within a playbook.
 * Steps are executed in order (defined by 'order' field).
 */
export interface PlaybookStep {
  id: string                             // Unique identifier
  name: string                           // Step name
  description: string                    // What this step does
  action: string                         // Action type (notify, scan, block, etc.)
  parameters: Record<string, unknown>    // Action-specific parameters
  order: number                          // Execution order
}

/**
 * Dashboard Statistics
 * 
 * Aggregated metrics for the main dashboard.
 * Provides high-level overview of security posture.
 */
export interface DashboardStats {
  total_incidents: number        // Total incidents in system
  open_incidents: number          // Incidents not yet resolved
  critical_alerts: number        // High-priority alerts
  vulnerabilities_found: number  // Total vulnerabilities
  network_events_today: number  // Network events in last 24h
  threat_intel_matches: number  // Matches against threat feeds
  avg_response_time: number     // Average incident response time (hours)
  resolved_this_week: number    // Incidents resolved this week
}

/**
 * EDR Endpoint Stats
 * 
 * Endpoint Detection and Response statistics.
 * Shows endpoint health and security status.
 */
export interface EDRStats {
  total_endpoints: number
  healthy_endpoints: number
  isolated_endpoints: number
  compromised_endpoints: number
  quarantined_files: number
  active_threats: number
  last_scan: string
}

/**
 * Chart Data Format
 * 
 * Generic format for chart data (used with Recharts).
 * Supports multiple datasets for comparison charts.
 */
export interface ChartData {
  labels: string[]              // X-axis labels
  datasets: {
    label: string               // Dataset name
    data: number[]             // Y-axis values
    borderColor?: string       // Line color (for line charts)
    backgroundColor?: string  // Fill color (for bar/area charts)
  }[]
}

/**
 * API Error Handler
 * 
 * Utility function to handle API errors consistently.
 * Extracts error message and displays toast notification.
 * 
 * @param error - The error object (unknown type)
 * @returns The error message string
 * 
 * Error handling priority:
 * 1. Axios error with response data message
 * 2. Axios error with response data detail
 * 3. Error object message
 * 4. Generic error message
 * 
 * Usage:
 * ```ts
 * try {
 *   await api.get('/api/incidents')
 * } catch (error) {
 *   const message = handleApiError(error)
 *   // Toast notification already shown
 *   // message contains the error string
 * }
 * ```
 */
export function handleApiError(error: unknown): string {
  // Check if it's an Axios error (HTTP request failed)
  if (error instanceof AxiosError) {
    // Try to get error message from response
    // Priority: message > detail > generic axios message
    const message = 
      error.response?.data?.message ||      // API custom message
      error.response?.data?.detail ||       // FastAPI validation error
      error.message                          // Axios default message
    
    // Show error toast to user
    toast.error(message)
    return message
  }
  
  // Handle non-Axios errors (JavaScript errors, etc.)
  const message = error instanceof Error 
    ? error.message                          // Use error message
    : 'An unexpected error occurred'         // Fallback message
  
  // Show error toast
  toast.error(message)
  return message
}

/**
 * Type Guard Examples

 * Functions to narrow types at runtime:
 * ```ts
 * function isIncident(obj: unknown): obj is Incident {
 *   return typeof obj === 'object' && 
 *          obj !== null && 
 *          'id' in obj && 
 *          'title' in obj
 * }
 * 
 * // Usage
 * if (isIncident(data)) {
 *   // data is typed as Incident
 * }
 * ```
 */

/**
 * Container from Container Monitor API
 */
export interface Container {
  id: string
  name: string
  image: string
  status: 'running' | 'stopped' | 'paused' | 'restarting'
  state: string
  ports: string
  created: string
  cpu: string
  memory: string
  network: string
  custom: boolean
  container_type: string
}

/**
 * Container List Response
 */
export interface ContainerListResponse {
  containers: Container[]
  total: number
  running: number
  stopped: number
  paused: number
}

/**
 * Container Stats
 */
export interface ContainerStats {
  container_id: string
  cpu_percent: number
  memory_usage: number
  memory_limit: number
  memory_percent: number
  network_rx: number
  network_tx: number
  block_read: number
  block_write: number
  timestamp: string
}

/**
 * Container Create Request
 */
export interface ContainerCreate {
  name: string
  image: string
  container_type: string
  ports?: string
  environment?: Record<string, string>
}

/**
 * GraphQL Types
 * 
 * TypeScript types for GraphQL queries.
 * Used with the graphql() client function.
 */

export interface GraphQLIncident {
  id: string
  title: string
  severity: string
  status: string
  created_at: string
}

export interface GraphQLAlert {
  id: string
  title: string
  severity: string
  timestamp: string
  source: string
}

export interface GraphQLThreatIntel {
  value: string
  type: string
  threat_level: string
  confidence: number
  source: string
}

export interface GraphQLNetworkStats {
  connections: number
  bytes_in: number
  bytes_out: number
  anomalies: number
}

export interface GraphQLVulnSummary {
  critical: number
  high: number
  medium: number
  low: number
}

/**
 * EDR Endpoint
 * 
 * Represents an endpoint in EDR system.
 */
export interface EDREndpoint {
  id: string
  hostname: string
  ip_address: string
  status: 'healthy' | 'isolated' | 'compromised' | 'offline'
  os: string
  last_seen: string
}

export interface EDRThreat {
  id: string
  endpoint_id: string
  hostname: string
  threat_name: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  status: 'detected' | 'quarantined' | 'cleared'
  detected_at: string
}

export interface CorrelationAlert {
  id: number
  rule_name: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  message: string
  attack_phase?: string
  kill_chain_stage?: string
  risk_score: number
  confidence: number
  matched_events: Record<string, unknown>[]
  status: 'open' | 'acknowledged' | 'in_review' | 'analyzed' | 'resolved'
  metadata: Record<string, unknown>
  analyst?: string
  analyst_notes?: string
  analyzed_at?: string
  forwarded_to_augur?: boolean
  augur_forwarded_at?: string
  created_at: string
  updated_at?: string
}

export interface CorrelationAlertStats {
  total: number
  open: number
  acknowledged: number
  resolved: number
  by_severity: Record<string, number>
  by_rule: Record<string, number>
  top_attack_phases: { phase: string; count: number }[]
}

export interface GeoEnrichment {
  country?: string
  city?: string
  latitude?: number
  longitude?: number
  continent?: string
  timezone?: string
}

/**
 * Alert Severity Level
 */
export type AlertSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

/**
 * Notification Channel Type
 */
export type ChannelType = 'email' | 'slack' | 'discord' | 'telegram' | 'pagerduty'

/**
 * Notification Status
 */
export type NotificationStatus = 'pending' | 'sent' | 'failed' | 'rate_limited'

/**
 * Alert Record
 * 
 * Represents an alert that has been sent through the alerting system.
 */
export type AlertStatus =
  | 'new'
  | 'open'
  | 'triaged'
  | 'assigned'
  | 'resolving'
  | 'resolved'
  | 'escalated'
  | 'in_augur'
  | 'closed_by_augur'
  | 'reopened'
  | 'deferred'

export interface AlertTransitionResponse {
  id: number
  status: AlertStatus
  available_transitions: AlertStatus[]
}

export interface AlertRecord {
  id: number
  title: string
  message: string
  severity: AlertSeverity
  source: string
  source_ip?: string
  user?: string
  metadata: Record<string, unknown>
  status?: AlertStatus
  analyst?: string
  analyst_notes?: string
  analyzed_at?: string
  forwarded_to_augur?: boolean
  augur_forwarded_at?: string
  dedupe_key?: string
  occurrence_count?: number
  first_seen_at?: string
  last_seen_at?: string
  assigned_to?: string
  assigned_at?: string
  resolved_at?: string
  reopened_at?: string
  escalation_id?: string
  augur_case_id?: string
  augur_case_url?: string
  closed_at?: string
  deferred_at?: string
  deferred_to?: string
  /** First analyst acknowledgment (first transition out of new/open). */
  triaged_at?: string
  /** Analyst verdict that this alert was a false positive. */
  false_positive?: boolean
  created_at: string
}

export interface AlertAnalyzeRequest {
  status: string
  analyst: string
  notes: string
}

export interface AlertForwardRequest {
  analyst?: string
  notes?: string
}

/** SOC report artifact (docs/REPORTING.md): per-alert or daily digest. */
export type ReportStatus = 'draft' | 'ready_for_review' | 'reviewed'

export interface AlertReport {
  id: number
  report_type: 'per_alert' | 'daily'
  entity_id?: number | null
  report_date?: string | null
  status: ReportStatus
  markdown: string
  generated_at?: string | null
  marked_ready_at?: string | null
  reviewed_at?: string | null
  reviewer?: string | null
  review_notes?: string | null
}

export interface ReportReviewRequest {
  reviewer: string
  review_notes?: string | null
}

export interface AlertTransitionRequest {
  target: AlertStatus
  assignee?: string
  analyst?: string
  notes?: string
  escalate?: boolean
  deferred_to?: string
}

/** Related-alert item surfaced by GET /api/v1/alerts/{id}/related (chain view). */
export interface RelatedAlertItem {
  alert_id: number
  title: string
  severity: AlertSeverity
  source: string
  status?: string
  occurrences: number
  created_at: string
}

export interface RelatedAlertsResponse {
  alert_id: number
  related: RelatedAlertItem[]
}

export interface RelatedCountsResponse {
  counts: Record<string, number>
}

/** Needs-attention result item: a full alert plus the reasons it was flagged. */
export interface NeedsAttentionItem extends AlertRecord {
  reasons: string[]
  failed_channels?: string[]
}

export interface NeedsAttentionResponse {
  alerts: NeedsAttentionItem[]
}

export interface AugurWebhookPayload {
  alert_id: number
  event: 'accepted' | 'in_progress' | 'resolved' | 'closed' | 'rejected'
  case_id?: string
  case_url?: string
  note?: string
}

/**
 * Channel Configuration
 * 
 * Configuration for a notification channel (email, slack, etc.)
 */
export interface ChannelConfig {
  id: number
  name: string
  channel_type: ChannelType
  enabled: boolean
  severity_min: AlertSeverity
  config: Record<string, unknown>
  created_at: string
  updated_at: string
}

/**
 * Notification Log
 * 
 * Record of a notification attempt.
 */
export interface NotificationLog {
  id: number
  alert_id: string
  channel_type: ChannelType
  status: NotificationStatus
  error_message?: string
  channel_config_id?: number
  sent_at: string
}

/**
 * Notification Statistics
 */
export interface NotificationStats {
  period_hours: number
  total_notifications: number
  sent: number
  failed: number
  rate_limited: number
  success_rate: number
  by_channel: Record<string, number>
  by_status: Record<string, number>
}

/** Per-status queue activity over the ops-metrics window (GET /alerts/stats). */
export interface OpsDigest {
  triaged: number
  assigned: number
  escalated: number
  closed: number
  deferred: number
  reopened: number
  false_positives: number
}

/** Ops metrics strip payload: queue throughput + time-to-triage digest. */
export interface OpsMetrics {
  period_hours: number
  total_alerts: number
  by_severity: Record<string, number>
  digest: OpsDigest
  time_to_triage_avg_minutes: number | null
  time_to_resolution_avg_minutes: number | null
}

/**
 * Available Channel Type
 * 
 * Information about a channel type for the UI.
 */
export interface AvailableChannelType {
  type: ChannelType
  name: string
  description: string
  config_fields: string[]
}

/**
 * Alert Create Request
 */
export interface AlertCreateRequest {
  title: string
  message: string
  severity: AlertSeverity
  source?: string
  source_ip?: string
  user?: string
  metadata?: Record<string, unknown>
  channels?: ChannelType[]
  incident_id?: number
}

/**
 * Channel Create Request
 */
export interface ChannelCreateRequest {
  name: string
  channel_type: ChannelType
  enabled?: boolean
  severity_min?: AlertSeverity
  config: Record<string, unknown>
}

/**
 * Channel Update Request
 */
export interface ChannelUpdateRequest {
  name?: string
  enabled?: boolean
  severity_min?: AlertSeverity
  config?: Record<string, unknown>
}