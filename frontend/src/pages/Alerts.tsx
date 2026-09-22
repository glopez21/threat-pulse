/**
 * Alerting Page
 *
 * ThreatPulse alerting console: persisted alert feed (default), notification
 * channel configuration, and delivery/statistics views.
 */

import { useMemo, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiBell,
  FiMail,
  FiMessageSquare,
  FiSend,
  FiSettings,
  FiX,
  FiAlertCircle,
  FiPlus,
  FiTrash2,
  FiRefreshCw,
  FiBarChart2,
  FiClock,
  FiXCircle,
  FiFileText,
  FiLink,
  FiExternalLink,
  FiCheckSquare,
  FiEye,
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import api, { alertingApi } from '../lib/api'
import { handleApiError } from '../types/api'
import { useAuthStore } from '../stores/auth'
import AlertTriageModal from '../components/AlertTriageModal'
import InlineTriagePanel from '../components/InlineTriagePanel'
import { DEFER_TARGETS } from '../lib/triage'
import type {
  AlertRecord,
  AlertStatus,
  ChannelConfig,
  NotificationStats,
  AvailableChannelType,
  AlertSeverity,
  ChannelType,
  ChannelCreateRequest,
  RelatedAlertItem,
  NeedsAttentionItem,
  OpsMetrics,
} from '../types/api'

/** Severity badge colors */
const severityColors: Record<AlertSeverity, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-400 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
}

const statusLabels: Record<string, { label: string; color: string }> = {
  new: { label: 'New', color: 'text-red-400 bg-red-500/10' },
  open: { label: 'Open', color: 'text-red-400 bg-red-500/10' },
  triaged: { label: 'Triaged', color: 'text-yellow-400 bg-yellow-500/10' },
  assigned: { label: 'Assigned', color: 'text-cyan-400 bg-cyan-500/10' },
  resolving: { label: 'Resolving', color: 'text-blue-400 bg-blue-500/10' },
  resolved: { label: 'Resolved', color: 'text-green-400 bg-green-500/10' },
  escalated: { label: 'Escalated', color: 'text-orange-400 bg-orange-500/10' },
  in_augur: { label: 'In Augur', color: 'text-cyber-secondary bg-cyber-secondary/10' },
  closed_by_augur: { label: 'Closed by Augur', color: 'text-green-400 bg-green-500/10' },
  reopened: { label: 'Reopened', color: 'text-red-400 bg-red-500/10' },
  deferred: { label: 'Deferred', color: 'text-amber-400 bg-amber-500/10' },
}

/** Lifecycle transition map (mirror of backend services/lifecycle.py). */
const ALLOWED_TRANSITIONS: Record<AlertStatus, AlertStatus[]> = {
  new: ['triaged', 'resolved', 'escalated', 'deferred'],
  open: ['triaged', 'resolved', 'escalated', 'deferred'],
  triaged: ['assigned', 'resolving', 'deferred'],
  assigned: ['resolving', 'escalated', 'deferred'],
  resolving: ['resolved', 'escalated', 'deferred'],
  resolved: ['reopened'],
  escalated: ['in_augur'],
  in_augur: ['closed_by_augur', 'reopened'],
  closed_by_augur: ['reopened'],
  reopened: ['triaged', 'resolved', 'escalated', 'deferred'],
  deferred: ['triaged', 'resolved', 'escalated'],
}

const LIFE_CYCLE_STATUSES: AlertStatus[] = [
  'new',
  'triaged',
  'assigned',
  'resolving',
  'resolved',
  'escalated',
  'in_augur',
  'closed_by_augur',
  'reopened',
  'deferred',
]

/** Channel type icons and colors */
const channelInfo: Record<ChannelType, { icon: typeof FiMail; color: string; name: string }> = {
  email: { icon: FiMail, color: 'text-gray-400', name: 'Email' },
  slack: { icon: FiMessageSquare, color: 'text-purple-400', name: 'Slack' },
  discord: { icon: FiMessageSquare, color: 'text-indigo-400', name: 'Discord' },
  telegram: { icon: FiSend, color: 'text-cyan-400', name: 'Telegram' },
  pagerduty: { icon: FiAlertCircle, color: 'text-red-400', name: 'PagerDuty' },
}

/** Status badge colors */
const statusColors: Record<string, string> = {
  sent: 'bg-green-500/20 text-green-400',
  failed: 'bg-red-500/20 text-red-400',
  rate_limited: 'bg-yellow-500/20 text-yellow-400',
  pending: 'bg-gray-500/20 text-gray-400',
}

type Tab = 'alerts' | 'channels' | 'stats'

function toArray<T>(data: unknown, key: string): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object') {
    const cast = data as Record<string, unknown>
    const inner = cast[key]
    if (Array.isArray(inner)) return inner as T[]
  }
  return []
}

function ago(ts: string): string {
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000)
  if (s < 60) return `${Math.round(s)}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}

export default function Alerts() {
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<Tab>('alerts')
  const [showAddChannel, setShowAddChannel] = useState(false)
  const [selectedChannelType, setSelectedChannelType] = useState<ChannelType>('email')
  const [statusFilter, setStatusFilter] = useState<AlertStatus | 'all'>('all')
  const [modalTarget, setModalTarget] = useState<{
    alert: AlertRecord
    mode: 'analyze' | 'forward'
  } | null>(null)
  const [relatedTarget, setRelatedTarget] = useState<AlertRecord | null>(null)
  const [attentionOnly, setAttentionOnly] = useState(false)
  const [inlineFor, setInlineFor] = useState<{ id: number; mode: 'analyze' | 'forward' } | null>(null)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [bulkNotes, setBulkNotes] = useState('')
  const [bulkAnalyst, setBulkAnalyst] = useState('')
  const [bulkDeferTo, setBulkDeferTo] = useState(DEFER_TARGETS[0].value)

  const authUser = useAuthStore((s) => s.user)

  /** Analyst identity options for in-row triage + bulk actions (same source the modal uses). */
  const { data: analysts } = useQuery<string[]>({
    queryKey: ['alerting-analyst-users'],
    queryFn: async () => {
      const res = await api.get('/api/auth/users')
      return (res.data as Array<{ username: string }>).map((u) => u.username)
    },
    staleTime: 60_000,
  })
  const defaultAnalyst = authUser?.username ?? (analysts?.[0] ?? 'unknown')

  /** Fetch channels */
  const { data: channels, isLoading: channelsLoading } = useQuery<ChannelConfig[]>({
    queryKey: ['alerting-channels'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/channels/')
      return toArray<ChannelConfig>(res.data, 'channels')
    },
  })

  /** Fetch persisted alerts (trailing slash required: the API 307-redirects otherwise) */
  const { data: alerts, isLoading: alertsLoading } = useQuery<AlertRecord[]>({
    queryKey: ['alerting-alerts'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/alerts/?skip=0&limit=200')
      return toArray<AlertRecord>(res.data, 'alerts')
    },
    refetchInterval: 30000,
  })

  /** Related-alert counts for the fetched alert set (chain visibility). */
  const alertIds = useMemo(() => (alerts ?? []).map((a) => a.id).join(','), [alerts])
  const { data: relatedCounts } = useQuery<Record<string, number>>({
    queryKey: ['alerting-related-counts', alertIds],
    queryFn: async () => {
      const res = await alertingApi.get(
        `/api/v1/alerts/related/counts?ids=${encodeURIComponent(alertIds)}`,
      )
      return (res.data?.counts as Record<string, number>) ?? {}
    },
    enabled: (alerts ?? []).length > 0,
    refetchInterval: 30000,
  })

  /** Needs-attention alert set (UI filter): untriaged SLA, no-case-orphan, etc. */
  const { data: attentionAlerts, isLoading: attentionLoading } = useQuery<NeedsAttentionItem[]>({
    queryKey: ['alerting-needs-attention'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/alerts/needs_attention')
      return (res.data?.alerts as NeedsAttentionItem[]) ?? []
    },
    refetchInterval: 30000,
  })

  /** Ops metrics digest for the top bar (trailing window queue throughput). */
  const { data: opsMetrics } = useQuery<OpsMetrics>({
    queryKey: ['alerting-ops-metrics'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/alerts/stats?hours=24')
      return res.data as OpsMetrics
    },
    refetchInterval: 30000,
  })

  const statusCounts = useMemo(() => {
    const counts = new Map<AlertStatus, number>()
    for (const a of alerts ?? []) {
      const s = a.status || 'open'
      counts.set(s as AlertStatus, (counts.get(s as AlertStatus) ?? 0) + 1)
    }
    return counts
  }, [alerts])

  const visibleAlerts = useMemo(
    () =>
      (alerts ?? []).filter(
        (a) => statusFilter === 'all' || a.status === statusFilter || (!a.status && statusFilter === 'open'),
      ),
    [alerts, statusFilter],
  )

  const rows = useMemo<NeedsAttentionItem[]>(
    () =>
      attentionOnly
        ? (attentionAlerts ?? [])
        : (visibleAlerts as NeedsAttentionItem[]),
    [attentionOnly, attentionAlerts, visibleAlerts],
  )

  /** Bulk-selection helpers + which actions are valid for the highlighted set. */
  const toggleSelected = (id: number) =>
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  const clearSelection = () => setSelected(new Set())

  /** Toggle the in-row triage editor for an alert (or collapse if already open). */
  const toggleInline = (id: number, mode: 'analyze' | 'forward') =>
    setInlineFor((cur) => (cur && cur.id === id && cur.mode === mode ? null : { id, mode }))

  const selectedRows = useMemo(
    () => rows.filter((r) => selected.has(r.id)),
    [rows, selected],
  )
  const triageEligible = useMemo(
    () => selectedRows.filter((r) => (ALLOWED_TRANSITIONS[r.status || 'open'] || []).includes('triaged')),
    [selectedRows],
  )
  const escalateEligible = useMemo(
    () => selectedRows.filter((r) => (ALLOWED_TRANSITIONS[r.status || 'open'] || []).includes('escalated')),
    [selectedRows],
  )
  const deferEligible = useMemo(
    () => selectedRows.filter((r) => (ALLOWED_TRANSITIONS[r.status || 'open'] || []).includes('deferred')),
    [selectedRows],
  )

  /** Fetch notification stats */
  const { data: stats, isLoading: statsLoading } = useQuery<NotificationStats>({
    queryKey: ['alerting-stats'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/notifications/stats')
      return res.data
    },
    refetchInterval: 30000,
  })

  /** Fetch available channel types */
  const { data: availableChannels } = useQuery<{ channels: AvailableChannelType[] }>({
    queryKey: ['alerting-available-channels'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/channels/available')
      return res.data
    },
  })

  const alertStats = useMemo(() => {
    const list = alerts ?? []
    const bySeverity: Record<string, number> = {}
    for (const a of list) {
      bySeverity[a.severity] = (bySeverity[a.severity] ?? 0) + 1
    }
    return {
      total: list.length,
      high: (bySeverity.high ?? 0) + (bySeverity.critical ?? 0),
      critical: bySeverity.critical ?? 0,
      bySeverity,
    }
  }, [alerts])

  /** Create channel mutation */
  const createChannel = useMutation({
    mutationFn: async (data: ChannelCreateRequest) => {
      const res = await alertingApi.post('/api/v1/channels/', data)
      return res.data
    },
    onSuccess: () => {
      toast.success('Channel created successfully')
      queryClient.invalidateQueries({ queryKey: ['alerting-channels'] })
      setShowAddChannel(false)
    },
    onError: (error) => handleApiError(error),
  })

  /** Delete channel mutation */
  const deleteChannel = useMutation({
    mutationFn: async (id: number) => {
      await alertingApi.delete(`/api/v1/channels/${id}`)
    },
    onSuccess: () => {
      toast.success('Channel deleted')
      queryClient.invalidateQueries({ queryKey: ['alerting-channels'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Test channel mutation */
  const testChannel = useMutation({
    mutationFn: async (id: number) => {
      const res = await alertingApi.post(`/api/v1/channels/${id}/test`, {
        test_message: 'This is a test notification from ThreatPulse.',
        test_severity: 'info',
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Test notification sent!')
    },
    onError: (error) => handleApiError(error),
  })

  /** Send test alert mutation */
  const sendTestAlert = useMutation({
    mutationFn: async () => {
      const res = await alertingApi.post('/api/v1/alerts/', {
        title: 'Test Alert from ThreatPulse',
        message: 'This is a test alert to verify the alerting system is working correctly.',
        severity: 'high',
        source: 'Alerting Service Test',
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Test alert sent!')
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
      queryClient.invalidateQueries({ queryKey: ['alerting-stats'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Transition alert through lifecycle mutation */
  const transitionAlert = useMutation({
    mutationFn: async ({
      id,
      status: target,
      analyst,
      notes,
      assignee,
    }: {
      id: number
      status: string
      analyst: string
      notes: string
      assignee?: string
    }) => {
      const res = await alertingApi.patch(`/api/v1/alerts/${id}/transition`, {
        target,
        analyst,
        notes,
        ...(assignee ? { assignee } : {}),
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Alert updated')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Escalate alert to Augur mutation */
  const escalateAlert = useMutation({
    mutationFn: async ({ id, analyst, notes }: { id: number; analyst: string; notes: string }) => {
      const res = await alertingApi.post(`/api/v1/alerts/${id}/escalate`, {
        analyst,
        notes,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Alert escalated to Augur')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Generate a comprehensive SOC report for this alert (stores a record) */
  const generateAlertReport = useMutation({
    mutationFn: async (id: number) => {
      const res = await alertingApi.get(`/api/v1/reports/alert/${id}`)
      return res.data
    },
    onSuccess: () => {
      toast.success('Report generated and stored')
      queryClient.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Defer alert up to an escalated tier (L2 SOC / Supervision / Engineer) */
  const deferAlert = useMutation({
    mutationFn: async ({
      id,
      analyst,
      notes,
      deferTo,
    }: {
      id: number
      analyst: string
      notes: string
      deferTo: string
    }) => {
      const res = await alertingApi.patch(`/api/v1/alerts/${id}/transition`, {
        target: 'deferred',
        analyst,
        notes,
        deferred_to: deferTo,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Alert deferred')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Bulk lifecycle transition across the selected queue rows (one toast, one refetch). */
  const bulkTransition = useMutation({
    mutationFn: async (
      items: { id: number; target: string; analyst: string; notes: string; deferred_to?: string }[],
    ) => {
      await Promise.all(
        items.map((it) =>
          alertingApi.patch(`/api/v1/alerts/${it.id}/transition`, {
            target: it.target,
            analyst: it.analyst,
            notes: it.notes,
            ...(it.deferred_to ? { deferred_to: it.deferred_to } : {}),
          }),
        ),
      )
    },
    onSuccess: () => {
      toast.success('Bulk update applied')
      setSelected(new Set())
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Bulk escalation of the selected rows to Augur (one toast, one refetch). */
  const bulkEscalate = useMutation({
    mutationFn: async (items: { id: number; analyst: string; notes: string }[]) => {
      await Promise.all(
        items.map((it) =>
          alertingApi.post(`/api/v1/alerts/${it.id}/escalate`, {
            analyst: it.analyst,
            notes: it.notes,
          }),
        ),
      )
    },
    onSuccess: () => {
      toast.success('Bulk escalation sent to Augur')
      setSelected(new Set())
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  const bulkPending = bulkTransition.isPending || bulkEscalate.isPending

  /** Toggle the false-positive analyst verdict on an alert (ops strip FP count). */
  const toggleFalsePositive = useMutation({
    mutationFn: async ({ id, false_positive }: { id: number; false_positive: boolean }) => {
      const res = await alertingApi.patch(`/api/v1/alerts/${id}/false-positive`, { false_positive })
      return res.data
    },
    onSuccess: () => {
      toast.success('False-positive verdict updated')
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
      queryClient.invalidateQueries({ queryKey: ['alerting-ops-metrics'] })
    },
    onError: (error) => handleApiError(error),
  })

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Alerting</h1>
        <div className="flex gap-2">
          <button
            onClick={() => sendTestAlert.mutate()}
            disabled={sendTestAlert.isPending}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-50"
          >
            <FiSend className="text-lg" />
            <span>Send Test Alert</span>
          </button>
        </div>
      </div>

      {/* Ops metrics strip — queue throughput + time-to-triage over the trailing 24h */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs uppercase tracking-wider text-gray-500">
            Ops metrics · trailing {opsMetrics?.period_hours ?? 24}h
          </h2>
          <span className="text-[11px] text-gray-600">per the alerting console</span>
        </div>
        {opsMetrics ? (
          <div className="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-9 gap-2">
            <MetricCell label="New" value={opsMetrics.total_alerts} color="text-blue-400" />
            <MetricCell label="Triaged" value={opsMetrics.digest.triaged} color="text-cyber-primary" />
            <MetricCell label="Escalated" value={opsMetrics.digest.escalated} color="text-cyber-secondary" />
            <MetricCell label="Deferred" value={opsMetrics.digest.deferred} color="text-amber-400" />
            <MetricCell label="Closed" value={opsMetrics.digest.closed} color="text-green-400" />
            <MetricCell label="Reopened" value={opsMetrics.digest.reopened} color="text-red-400" />
            <MetricCell
              label="False pos."
              value={opsMetrics.digest.false_positives}
              color="text-orange-400"
            />
            <MetricCell
              label="Triage avg"
              value={fmtMin(opsMetrics.time_to_triage_avg_minutes)}
              color="text-cyan-400"
            />
            <MetricCell
              label="Resolve avg"
              value={fmtMin(opsMetrics.time_to_resolution_avg_minutes)}
              color="text-violet-400"
            />
          </div>
        ) : (
          <div className="text-sm text-gray-500">Computing ops metrics...</div>
        )}
      </div>

      {/* Tabs */}
      <div className="flex border-b border-cyber-primary/20">
        <TabButton
          active={activeTab === 'alerts'}
          onClick={() => setActiveTab('alerts')}
          icon={FiAlertCircle}
          label="Alerts"
        />
        <TabButton
          active={activeTab === 'channels'}
          onClick={() => setActiveTab('channels')}
          icon={FiSettings}
          label="Channels"
        />
        <TabButton
          active={activeTab === 'stats'}
          onClick={() => setActiveTab('stats')}
          icon={FiBarChart2}
          label="Statistics"
        />
      </div>

      {/* Alert Feed */}
      {activeTab === 'alerts' && (
        <div className="space-y-4">
          {/* Status filter */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => {
                setAttentionOnly(false)
                setStatusFilter('all')
                setSelected(new Set())
                setInlineFor(null)
              }}
              className={`px-3 py-1 rounded-full text-xs border transition-colors ${
                statusFilter === 'all' && !attentionOnly
                  ? 'border-cyber-primary text-cyber-primary bg-cyber-primary/10'
                  : 'border-cyber-primary/20 text-gray-400 hover:border-cyber-primary/40'
              }`}
            >
              All · {(alerts ?? []).length}
            </button>
            <button
              onClick={() => {
                setAttentionOnly((v) => !v)
                setSelected(new Set())
                setInlineFor(null)
              }}
              className={`px-3 py-1 rounded-full text-xs border transition-colors ${
                attentionOnly
                  ? 'border-amber-400 text-amber-300 bg-amber-400/10'
                  : 'border-amber-400/30 text-amber-400/80 hover:border-amber-400/60'
              }`}
            >
              Needs attention · {attentionAlerts?.length ?? 0}
            </button>
            {LIFE_CYCLE_STATUSES.map((s) => (
              <button
                key={s}
                onClick={() => {
                  setAttentionOnly(false)
                  setStatusFilter(s)
                  setSelected(new Set())
                  setInlineFor(null)
                }}
                className={`px-3 py-1 rounded-full text-xs border transition-colors ${
                  statusFilter === s
                    ? 'border-cyber-primary text-cyber-primary bg-cyber-primary/10'
                    : 'border-cyber-primary/20 text-gray-400 hover:border-cyber-primary/40'
                }`}
              >
                {statusLabels[s].label} · {statusCounts.get(s) ?? 0}
              </button>
            ))}
          </div>

          {/* Bulk queue actions for the selected rows */}
          {selected.size > 0 && (
            <div className="flex flex-wrap items-center gap-2 bg-cyber-darker rounded-lg p-3 border border-cyber-primary/20">
              <button
                onClick={clearSelection}
                disabled={bulkPending}
                className="flex items-center gap-1 px-2 py-1.5 rounded text-xs font-mono text-gray-300 hover:text-gray-100 disabled:opacity-50"
              >
                <FiX />
                {selected.size} selected
              </button>
              <input
                type="text"
                value={bulkNotes}
                onChange={(e) => setBulkNotes(e.target.value)}
                placeholder="Shared note appended to each selected alert..."
                className="flex-1 min-w-[180px] px-3 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-xs text-gray-200"
              />
              <select
                value={bulkAnalyst || defaultAnalyst}
                onChange={(e) => setBulkAnalyst(e.target.value)}
                className="px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-xs text-gray-200"
              >
                {[...new Set([...(analysts ?? []), bulkAnalyst || defaultAnalyst])].map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
              <button
                onClick={() =>
                  bulkTransition.mutate(
                    triageEligible.map((a) => ({
                      id: a.id,
                      target: 'triaged',
                      analyst: bulkAnalyst || defaultAnalyst,
                      notes: bulkNotes,
                    })),
                  )
                }
                disabled={bulkPending || triageEligible.length === 0}
                className="flex items-center gap-1 px-3 py-1.5 bg-cyber-primary text-cyber-dark rounded-lg text-xs hover:opacity-90 disabled:opacity-50"
              >
                <FiCheckSquare />
                Mark triaged ({triageEligible.length})
              </button>
              <button
                onClick={() =>
                  bulkEscalate.mutate(
                    escalateEligible.map((a) => ({
                      id: a.id,
                      analyst: bulkAnalyst || defaultAnalyst,
                      notes: bulkNotes,
                    })),
                  )
                }
                disabled={bulkPending || escalateEligible.length === 0}
                className="flex items-center gap-1 px-3 py-1.5 bg-cyber-secondary text-cyber-dark rounded-lg text-xs hover:opacity-90 disabled:opacity-50"
              >
                <FiSend />
                Escalate ({escalateEligible.length})
              </button>
              <div className="flex items-center gap-1">
                <select
                  value={bulkDeferTo}
                  onChange={(e) => setBulkDeferTo(e.target.value)}
                  className="px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-xs text-gray-200"
                >
                  {DEFER_TARGETS.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
                <button
                  onClick={() =>
                    bulkTransition.mutate(
                      deferEligible.map((a) => ({
                        id: a.id,
                        target: 'deferred',
                        analyst: bulkAnalyst || defaultAnalyst,
                        notes: bulkNotes,
                        deferred_to: bulkDeferTo,
                      })),
                    )
                  }
                  disabled={bulkPending || deferEligible.length === 0}
                  className="px-3 py-1.5 bg-amber-500/15 border border-amber-500/40 text-amber-400 rounded-lg text-xs hover:bg-amber-500/25 disabled:opacity-50"
                >
                  Defer ({deferEligible.length})
                </button>
              </div>
            </div>
          )}

          {attentionOnly ? (
            attentionLoading ? (
              <div className="text-center py-8 text-gray-500">Scanning for alerts needing attention...</div>
            ) : rows.length === 0 ? (
              <div className="text-center py-8 text-gray-500 bg-cyber-darker rounded-lg">
                Nothing needs attention right now.
              </div>
            ) : (
              <div className="space-y-2">
                {rows
                  .slice()
                  .sort((a, b) => (b.reasons?.length ?? 0) - (a.reasons?.length ?? 0))
                  .map((alert) => {
                    const badge = statusLabels[alert.status || 'open'] || statusLabels.open
                    const allowed = ALLOWED_TRANSITIONS[alert.status || 'open'] || []
                    const current = alert.status || 'open'
                    const attention = alert as NeedsAttentionItem
                    return (
                      <div key={alert.id} className="space-y-2">
                        <div className="bg-cyber-darker rounded-lg p-4 border border-amber-400/20 flex flex-wrap items-start gap-x-6 gap-y-1">
                        <input
                          type="checkbox"
                          checked={selected.has(alert.id)}
                          onChange={() => toggleSelected(alert.id)}
                          className="h-4 w-4 mt-0.5 shrink-0 rounded border-cyber-primary/40 bg-cyber-dark accent-cyan-500"
                        />
                        <span
                          className={`shrink-0 px-2 py-0.5 rounded text-xs border mt-0.5 ${severityColors[alert.severity]}`}
                        >
                          {alert.severity.toUpperCase()}
                        </span>
                        <div className="flex-1 min-w-[240px]">
                          <div className="flex items-center gap-2 flex-wrap">
                            <h3 className="font-semibold text-gray-200">{alert.title}</h3>
                            {alert.false_positive && (
                              <span className="px-2 py-0.5 rounded text-xs bg-orange-500/10 text-orange-400 border border-orange-500/30">
                                FP
                              </span>
                            )}
                            {alert.user && (
                              <span className="text-xs text-gray-500">
                                user <span className="text-gray-300 font-mono">{alert.user}</span>
                              </span>
                            )}
                          </div>
                          <p className="text-sm text-gray-400 mt-1">{alert.message}</p>
                          {attention.reasons?.length ? (
                            <div className="flex gap-1 flex-wrap mt-2">
                              {attention.reasons.map((r) => (
                                <span
                                  key={r}
                                  className="px-1.5 py-0.5 rounded text-[10px] bg-amber-400/10 text-amber-300 border border-amber-400/30"
                                >
                                  {r}
                                </span>
                              ))}
                              {(attention.failed_channels ?? []).map((c) => (
                                <span
                                  key={c}
                                  className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/10 text-red-400 border border-red-500/30"
                                >
                                  {c}
                                </span>
                              ))}
                            </div>
                          ) : null}
                          <div className="flex gap-4 mt-2 text-xs text-gray-500 flex-wrap">
                            <span>
                              Source: <span className="text-gray-300">{alert.source}</span>
                            </span>
                            {alert.source_ip && (
                              <span>
                                IP: <span className="font-mono text-orange-300">{alert.source_ip}</span>
                              </span>
                            )}
                            <span className="flex items-center gap-1">
                              <FiClock />
                              {ago(alert.last_seen_at || alert.created_at)}
                            </span>
                            {alert.status === 'escalated' && (
                              <span className="font-mono text-cyber-secondary/80">
                                {alert.escalation_id}
                              </span>
                            )}
                            {alert.created_at && (
                              <span>
                                First:{' '}
                                <span className="text-gray-400">
                                  {ago(alert.first_seen_at || alert.created_at)}
                                </span>
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="flex flex-col items-end gap-2">
                          <span className={`px-2 py-0.5 rounded text-xs ${badge.color}`}>
                            {badge.label}
                          </span>
                          {allowed.length > 0 && (
                            <>
                              <button
                                onClick={() => toggleInline(alert.id, 'analyze')}
                                disabled={transitionAlert.isPending}
                                className={`px-2 py-1 bg-cyber-dark rounded text-xs hover:bg-cyber-primary/10 disabled:opacity-50 ${
                                  inlineFor?.id === alert.id && inlineFor.mode === 'analyze'
                                    ? 'text-gray-200 ring-1 ring-cyber-primary'
                                    : 'text-cyber-primary'
                                }`}
                              >
                                {current === 'reopened' || current === 'new' || current === 'open'
                                  ? 'Triage'
                                  : 'Update'}
                              </button>
                              {allowed.includes('escalated' as AlertStatus) && (
                                <button
                                  onClick={() => toggleInline(alert.id, 'forward')}
                                  disabled={escalateAlert.isPending}
                                  className={`px-2 py-1 bg-cyber-dark rounded text-xs hover:bg-cyber-secondary/10 disabled:opacity-50 ${
                                    inlineFor?.id === alert.id && inlineFor.mode === 'forward'
                                      ? 'text-cyber-secondary ring-1 ring-cyber-secondary'
                                      : 'text-cyber-secondary'
                                  }`}
                                >
                                  Escalate
                                </button>
                              )}
                              <button
                                onClick={() => toggleFalsePositive.mutate({ id: alert.id, false_positive: !alert.false_positive })}
                                disabled={toggleFalsePositive.isPending}
                                className={`px-2 py-1 rounded text-xs border disabled:opacity-50 ${
                                  alert.false_positive
                                    ? 'bg-orange-500/20 border-orange-500/50 text-orange-300'
                                    : 'bg-cyber-dark border-transparent text-gray-500 hover:text-orange-300 hover:border-orange-500/30'
                                }`}
                                title={alert.false_positive ? 'Marked false positive — click to clear' : 'Mark as false positive'}
                              >
                                FP
                              </button>
                              <button
                                onClick={() => setModalTarget({ alert, mode: 'analyze' })}
                                disabled={transitionAlert.isPending || escalateAlert.isPending}
                                className="px-2 py-1 bg-cyber-dark rounded text-xs text-gray-400 hover:text-gray-200 disabled:opacity-50"
                                title="Full workbench review"
                              >
                                <FiEye />
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                      {inlineFor?.id === alert.id && (
                        <InlineTriagePanel
                          mode={inlineFor.mode}
                          alert={alert}
                          statusOptions={
                            inlineFor.mode === 'analyze'
                              ? allowed.map((t) => ({ value: t, label: statusLabels[t].label }))
                              : []
                          }
                          analystOptions={analysts ?? []}
                          defaultAnalyst={defaultAnalyst}
                          busy={transitionAlert.isPending || escalateAlert.isPending || deferAlert.isPending}
                          onCancel={() => setInlineFor(null)}
                          onAnalyze={(status, analyst, notes, assignee) =>
                            transitionAlert.mutate(
                              { id: alert.id, status, analyst, notes, assignee },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                          onDefer={(analyst, notes, deferTo) =>
                            deferAlert.mutate(
                              { id: alert.id, analyst, notes, deferTo },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                          onForward={(analyst, notes) =>
                            escalateAlert.mutate(
                              { id: alert.id, analyst, notes },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                        />
                      )}
                    </div>
                    )
                  })}
              </div>
            )
          ) : alertsLoading ? (
            <div className="text-center py-8 text-gray-500">Loading alerts...</div>
          ) : (alerts ?? []).length === 0 ? (
            <div className="text-center py-8 text-gray-500 bg-cyber-darker rounded-lg">
              No alerts recorded yet.
            </div>
          ) : (
            <div className="space-y-2">
              {visibleAlerts.map((alert) => {
                const badge = statusLabels[alert.status || 'open'] || statusLabels.open
                const allowed = ALLOWED_TRANSITIONS[alert.status || 'open'] || []
                const current = alert.status || 'open'
                return (
                  <div key={alert.id} className="space-y-2">
                    <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 flex flex-wrap items-start gap-x-6 gap-y-1">
                    <input
                      type="checkbox"
                      checked={selected.has(alert.id)}
                      onChange={() => toggleSelected(alert.id)}
                      className="h-4 w-4 mt-0.5 shrink-0 rounded border-cyber-primary/40 bg-cyber-dark accent-cyan-500"
                    />
                    <span
                      className={`shrink-0 px-2 py-0.5 rounded text-xs border mt-0.5 ${severityColors[alert.severity]}`}
                    >
                      {alert.severity.toUpperCase()}
                    </span>
                    {alert.occurrence_count && alert.occurrence_count > 1 && (
                      <span className="shrink-0 mt-0.5 px-2 py-0.5 rounded text-xs bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30">
                        x{alert.occurrence_count}
                      </span>
                    )}
                    <div className="flex-1 min-w-[240px]">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="font-semibold text-gray-200">{alert.title}</h3>
                        {alert.analyst_notes?.includes('[augur]') && (
                          <span className="px-2 py-0.5 rounded text-xs bg-violet-500/15 text-violet-300 border border-violet-500/30">
                            augur sync
                          </span>
                        )}
                        {alert.false_positive && (
                          <span className="px-2 py-0.5 rounded text-xs bg-orange-500/10 text-orange-400 border border-orange-500/30">
                            FP
                          </span>
                        )}
                        {alert.user && (
                          <span className="text-xs text-gray-500">
                            user <span className="text-gray-300 font-mono">{alert.user}</span>
                          </span>
                        )}
                      </div>
                      <p className="text-sm text-gray-400 mt-1">{alert.message}</p>
                      <div className="flex gap-4 mt-2 text-xs text-gray-500 flex-wrap">
                        <span>
                          Source: <span className="text-gray-300">{alert.source}</span>
                        </span>
                        {alert.source_ip && (
                          <span>
                            IP: <span className="font-mono text-orange-300">{alert.source_ip}</span>
                          </span>
                        )}
                        <span className="flex items-center gap-1">
                          <FiClock />
                          {ago(alert.last_seen_at || alert.created_at)}
                        </span>
                        {alert.assigned_to && (
                          <span>
                            Assigned: <span className="text-cyber-primary">{alert.assigned_to}</span>
                          </span>
                        )}
                        {alert.escalation_id && (
                          <span>
                            Escalation:{' '}
                            <span className="font-mono text-cyber-secondary/80">
                              {alert.escalation_id}
                            </span>
                          </span>
                        )}
                        {alert.augur_case_id &&
                          (alert.augur_case_url ? (
                            <a
                              href={alert.augur_case_url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-cyber-secondary underline decoration-cyber-secondary/40 hover:decoration-cyber-secondary"
                            >
                              Augur case: <span className="font-mono">{alert.augur_case_id}</span>
                              <FiExternalLink className="text-xs" />
                            </a>
                          ) : (
                            <span>
                              Augur case:{' '}
                              <span className="font-mono text-cyber-secondary">
                                {alert.augur_case_id}
                              </span>
                            </span>
                          ))}
                        {relatedCounts?.[String(alert.id)] ? (
                          <button
                            onClick={() => setRelatedTarget(alert)}
                            className="inline-flex items-center gap-1 text-amber-400 border border-amber-400/20 bg-amber-400/5 px-1.5 py-0.5 rounded hover:bg-amber-400/10"
                          >
                            <FiLink className="text-xs" />
                            Related: {relatedCounts[String(alert.id)]}
                          </button>
                        ) : null}
                        {alert.occurrence_count && alert.occurrence_count > 1 && (
                          <span>
                            First:{' '}
                            <span className="text-gray-400">{ago(alert.first_seen_at || alert.created_at)}</span>
                          </span>
                        )}
                      </div>
                      {alert.analyst_notes && (
                        <p className="text-xs text-gray-500 mt-1 italic border-l-2 border-cyber-primary/30 pl-2">
                          {alert.analyst_notes}
                        </p>
                      )}
                    </div>
                    <div className="flex flex-col items-end gap-2">
                      <span className={`px-2 py-0.5 rounded text-xs ${badge.color}`}>
                        {badge.label}
                      </span>
                      {alert.forwarded_to_augur && (
                        <span className="text-[10px] text-cyber-secondary">To Augur</span>
                      )}
                      <div className="flex gap-1">
                        <button
                          onClick={() => generateAlertReport.mutate(alert.id)}
                          disabled={generateAlertReport.isPending}
                          className="px-2 py-1 bg-cyber-dark rounded text-xs text-amber-400 hover:bg-amber-400/10 disabled:opacity-50"
                        >
                          <FiFileText className="inline mr-1" />
                          {generateAlertReport.isPending ? 'Writing...' : 'Report'}
                        </button>
                        {allowed.length > 0 && (
                          <button
                            onClick={() => toggleInline(alert.id, 'analyze')}
                            disabled={transitionAlert.isPending}
                            className={`px-2 py-1 bg-cyber-dark rounded text-xs hover:bg-cyber-primary/10 disabled:opacity-50 ${
                              inlineFor?.id === alert.id && inlineFor.mode === 'analyze'
                                ? 'text-gray-200 ring-1 ring-cyber-primary'
                                : 'text-cyber-primary'
                            }`}
                          >
                            {current === 'reopened' || current === 'new' || current === 'open'
                              ? 'Triage'
                              : 'Update'}
                          </button>
                        )}
                        {allowed.includes('escalated' as AlertStatus) && (
                          <button
                            onClick={() => toggleInline(alert.id, 'forward')}
                            disabled={escalateAlert.isPending}
                            className={`px-2 py-1 bg-cyber-dark rounded text-xs hover:bg-cyber-secondary/10 disabled:opacity-50 ${
                              inlineFor?.id === alert.id && inlineFor.mode === 'forward'
                                ? 'text-cyber-secondary ring-1 ring-cyber-secondary'
                                : 'text-cyber-secondary'
                            }`}
                          >
                            Escalate
                          </button>
                        )}
                        <button
                          onClick={() => toggleFalsePositive.mutate({ id: alert.id, false_positive: !alert.false_positive })}
                          disabled={toggleFalsePositive.isPending}
                          className={`px-2 py-1 rounded text-xs border disabled:opacity-50 ${
                            alert.false_positive
                              ? 'bg-orange-500/20 border-orange-500/50 text-orange-300'
                              : 'bg-cyber-dark border-transparent text-gray-500 hover:text-orange-300 hover:border-orange-500/30'
                          }`}
                          title={alert.false_positive ? 'Marked false positive — click to clear' : 'Mark as false positive'}
                        >
                          FP
                        </button>
                        <button
                          onClick={() => setModalTarget({ alert, mode: 'analyze' })}
                          disabled={transitionAlert.isPending || escalateAlert.isPending}
                          className="px-2 py-1 bg-cyber-dark rounded text-xs text-gray-400 hover:text-gray-200 disabled:opacity-50"
                          title="Full workbench review"
                        >
                          <FiEye />
                        </button>
                      </div>
                    </div>
                    </div>
                      {inlineFor?.id === alert.id && (
                        <InlineTriagePanel
                          mode={inlineFor.mode}
                          alert={alert}
                          statusOptions={
                            inlineFor.mode === 'analyze'
                              ? allowed.map((t) => ({ value: t, label: statusLabels[t].label }))
                              : []
                          }
                          analystOptions={analysts ?? []}
                          defaultAnalyst={defaultAnalyst}
                          busy={transitionAlert.isPending || escalateAlert.isPending || deferAlert.isPending}
                          onCancel={() => setInlineFor(null)}
                          onAnalyze={(status, analyst, notes, assignee) =>
                            transitionAlert.mutate(
                              { id: alert.id, status, analyst, notes, assignee },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                          onDefer={(analyst, notes, deferTo) =>
                            deferAlert.mutate(
                              { id: alert.id, analyst, notes, deferTo },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                          onForward={(analyst, notes) =>
                            escalateAlert.mutate(
                              { id: alert.id, analyst, notes },
                              { onSuccess: () => setInlineFor(null) },
                            )
                          }
                        />
                      )}
                    </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* Channels */}
      {activeTab === 'channels' && (
        <div className="space-y-4">
          <div className="flex justify-between items-center">
            <h2 className="text-lg font-semibold text-gray-200">Notification Channels</h2>
            <button
              onClick={() => setShowAddChannel(true)}
              className="flex items-center gap-2 px-4 py-2 bg-cyber-darker border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary"
            >
              <FiPlus />
              <span>Add Channel</span>
            </button>
          </div>

          {channelsLoading ? (
            <div className="text-center py-8 text-gray-500">Loading channels...</div>
          ) : (channels ?? []).length === 0 ? (
            <div className="text-center py-8 text-gray-500 bg-cyber-darker rounded-lg">
              No channels configured. Add a channel to start receiving notifications.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(channels ?? []).map((channel) => {
                const info = channelInfo[channel.channel_type as ChannelType]
                const Icon = info?.icon || FiBell
                return (
                  <div
                    key={channel.id}
                    className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10"
                  >
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-3">
                        <div className={`p-2 rounded-lg bg-cyber-dark ${info?.color}`}>
                          <Icon className="text-xl" />
                        </div>
                        <div>
                          <h3 className="font-semibold text-gray-200">{channel.name}</h3>
                          <p className="text-sm text-gray-500">{info?.name || channel.channel_type}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-2 py-1 rounded text-xs ${
                            channel.enabled
                              ? 'bg-green-500/20 text-green-400'
                              : 'bg-gray-500/20 text-gray-400'
                          }`}
                        >
                          {channel.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                        <span
                          className={`px-2 py-1 rounded text-xs ${
                            severityColors[channel.severity_min as AlertSeverity]
                          }`}
                        >
                          {channel.severity_min.toUpperCase()}
                        </span>
                      </div>
                    </div>
                    <div className="flex gap-2 mt-4">
                      <button
                        onClick={() => testChannel.mutate(channel.id)}
                        disabled={testChannel.isPending}
                        className="flex items-center gap-1 px-3 py-1.5 bg-cyber-dark rounded text-sm text-gray-300 hover:text-cyber-primary"
                      >
                        <FiRefreshCw className="text-sm" />
                        Test
                      </button>
                      <button
                        onClick={() => deleteChannel.mutate(channel.id)}
                        disabled={deleteChannel.isPending}
                        className="flex items-center gap-1 px-3 py-1.5 bg-cyber-dark rounded text-sm text-gray-300 hover:text-red-400"
                      >
                        <FiTrash2 className="text-sm" />
                        Delete
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* Statistics */}
      {activeTab === 'stats' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-gray-200">Statistics</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <h3 className="font-semibold text-gray-200 mb-4">Alerts by Severity</h3>
              <div className="space-y-3">
                {Object.entries(alertStats.bySeverity).map(([sev, count]) => (
                  <div key={sev}>
                    <div className="flex justify-between text-sm mb-1">
                      <span
                        className={`px-2 py-0.5 rounded text-xs border ${severityColors[sev as AlertSeverity] || severityColors.info}`}
                      >
                        {sev.toUpperCase()}
                      </span>
                      <span className="text-gray-400">{count as number}</span>
                    </div>
                    <div className="h-2 bg-cyber-dark rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${alertStats.total ? ((count as number) / alertStats.total) * 100 : 0}%`,
                          backgroundColor:
                            sev === 'critical'
                              ? '#ef4444'
                              : sev === 'high'
                                ? '#f97316'
                                : sev === 'medium'
                                  ? '#eab308'
                                  : '#22c55e',
                        }}
                      />
                    </div>
                  </div>
                ))}
                {Object.keys(alertStats.bySeverity).length === 0 && (
                  <p className="text-gray-500 text-sm">No alert data available</p>
                )}
              </div>
            </div>

            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <h3 className="font-semibold text-gray-200 mb-4">Notifications by Channel</h3>
              <div className="space-y-3">
                {Object.entries(stats?.by_channel || {}).map(([channel, count]) => {
                  const info = channelInfo[channel as ChannelType]
                  const Icon = info?.icon || FiBell
                  const percentage = stats?.total_notifications
                    ? ((count as number) / stats.total_notifications) * 100
                    : 0
                  return (
                    <div key={channel}>
                      <div className="flex justify-between text-sm mb-1">
                        <span className="flex items-center gap-2 text-gray-300">
                          <Icon className={info?.color} />
                          {info?.name || channel}
                        </span>
                        <span className="text-gray-400">{count as number}</span>
                      </div>
                      <div className="h-2 bg-cyber-dark rounded-full overflow-hidden">
                        <div
                          className="h-full bg-cyber-primary rounded-full"
                          style={{ width: `${percentage}%` }}
                        />
                      </div>
                    </div>
                  )
                })}
                {Object.keys(stats?.by_channel || {}).length === 0 && (
                  <p className="text-gray-500 text-sm">No channel data available</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Add Channel Modal */}
      {showAddChannel && (
        <AddChannelModal
          availableChannels={availableChannels?.channels || []}
          selectedType={selectedChannelType}
          onTypeChange={setSelectedChannelType}
          onSubmit={(data) => createChannel.mutate(data)}
          onClose={() => setShowAddChannel(false)}
          isLoading={createChannel.isPending}
        />
      )}

      {/* Triage / Escalate Modal */}
      {modalTarget && (
        <AlertTriageModal
          isOpen={!!modalTarget}
          mode={modalTarget.mode}
          alert={modalTarget.alert}
          statusOptions={
            modalTarget.mode === 'analyze'
              ? (ALLOWED_TRANSITIONS[modalTarget.alert.status || 'open'] || []).map((t) => ({
                  value: t,
                  label: statusLabels[t].label,
                }))
              : undefined
          }
          onAnalyze={(status, analyst, notes, assignee) =>
            transitionAlert.mutate({
              id: modalTarget.alert.id,
              status,
              analyst,
              notes,
              assignee,
            })
          }
          onDefer={(status, analyst, notes, deferTo) =>
            deferAlert.mutate({ id: modalTarget.alert.id, analyst, notes, deferTo })
          }
          onForward={(analyst, notes) =>
            escalateAlert.mutate({ id: modalTarget.alert.id, analyst, notes })
          }
          onClose={() => setModalTarget(null)}
          isBusy={transitionAlert.isPending || escalateAlert.isPending || deferAlert.isPending}
        />
      )}

      {/* Related Alerts Modal (chain visibility) */}
      {relatedTarget && <RelatedAlertsModal alert={relatedTarget} onClose={() => setRelatedTarget(null)} />}
    </div>
  )
}

/** Format a minutes value for the ops strip (empty when unknown). */
function fmtMin(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value < 60) return `${Math.round(value)}m`
  return `${Math.round(value / 60)}h ${Math.round(value % 60)}m`
}

/** Single cell of the ops metrics strip. */
function MetricCell({
  label,
  value,
  color,
}: {
  label: string
  value: string | number
  color: string
}) {
  return (
    <div className="bg-cyber-dark rounded-lg p-3 border border-cyber-primary/10">
      <p className="text-[10px] uppercase tracking-wide text-gray-500">{label}</p>
      <p className={`text-lg font-semibold mt-0.5 ${color}`}>{value}</p>
    </div>
  )
}

/** Tab Button Component */
function TabButton({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean
  onClick: () => void
  icon: typeof FiBell
  label: string
}) {
  return (
    <button
      onClick={onClick}
      className={`flex items-center gap-2 px-4 py-3 border-b-2 transition-colors ${
        active
          ? 'border-cyber-primary text-cyber-primary'
          : 'border-transparent text-gray-400 hover:text-gray-200'
      }`}
    >
      <Icon />
      <span>{label}</span>
    </button>
  )
}

/** Related Alerts Modal — surfaces the same-IP/user chain the escalation package carries. */
function RelatedAlertsModal({
  alert,
  onClose,
}: {
  alert: AlertRecord
  onClose: () => void
}) {
  const { data, isLoading } = useQuery<RelatedAlertItem[]>({
    queryKey: ['alerting-related', alert.id],
    queryFn: async () => {
      const res = await alertingApi.get(`/api/v1/alerts/${alert.id}/related`)
      return (res.data?.related as RelatedAlertItem[]) ?? []
    },
  })

  const related = data ?? []

  return (
    <div
      className="fixed inset-0 bg-black/50 flex items-center justify-center z-50"
      onClick={onClose}
    >
      <div
        className="bg-cyber-darker rounded-lg p-6 w-full max-w-2xl border border-cyber-primary/20 max-h-[85vh] flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex justify-between items-center mb-4">
          <div>
            <h2 className="text-xl font-bold text-gray-200">Related alerts</h2>
            <p className="text-xs text-gray-500 mt-1">
              Same source IP / user within the last 24h — the chain for #
              <span className="font-mono">{alert.id}</span> · {alert.title}
            </p>
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-200">
            <FiX />
          </button>
        </div>

        {isLoading ? (
          <div className="text-center py-10 text-gray-500">Loading related alerts...</div>
        ) : related.length === 0 ? (
          <div className="text-center py-10 text-gray-500 bg-cyber-dark rounded-lg">
            No related alerts in the last 24h for this chain.
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto space-y-2">
            {related.map((r) => {
              const badge = statusLabels[r.status || 'open'] || statusLabels.open
              return (
                <div
                  key={r.alert_id}
                  className="bg-cyber-dark rounded-lg p-3 border border-cyber-primary/10 flex items-start gap-3"
                >
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded text-xs border ${severityColors[r.severity]}`}
                  >
                    {r.severity.toUpperCase()}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-xs text-cyber-secondary">#{r.alert_id}</span>
                      <span className="font-medium text-gray-200 truncate">{r.title}</span>
                    </div>
                    <div className="text-xs text-gray-500 mt-1 flex gap-3 flex-wrap">
                      <span>
                        Source: <span className="text-gray-300">{r.source}</span>
                      </span>
                      {r.occurrences > 1 && <span>x{r.occurrences}</span>}
                      <span className="flex items-center gap-1">
                        <FiClock />
                        {ago(r.created_at)}
                      </span>
                    </div>
                  </div>
                  <span className={`shrink-0 px-2 py-0.5 rounded text-xs ${badge.color}`}>
                    {badge.label}
                  </span>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}

/** Add Channel Modal Component */
function AddChannelModal({
  availableChannels,
  selectedType,
  onTypeChange,
  onSubmit,
  onClose,
  isLoading,
}: {
  availableChannels: AvailableChannelType[]
  selectedType: ChannelType
  onTypeChange: (type: ChannelType) => void
  onSubmit: (data: ChannelCreateRequest) => void
  onClose: () => void
  isLoading: boolean
}) {
  const [name, setName] = useState('')
  const [config, setConfig] = useState<Record<string, string>>({})

  const currentChannel = availableChannels.find((c) => c.type === selectedType)

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    onSubmit({
      name,
      channel_type: selectedType,
      enabled: true,
      severity_min: 'low',
      config,
    })
  }

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div className="bg-cyber-darker rounded-lg p-6 w-full max-w-md border border-cyber-primary/20">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-xl font-bold text-gray-200">Add Channel</h2>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-200">
            <FiX />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm text-gray-400 mb-2">Channel Type</label>
            <div className="grid grid-cols-3 gap-2">
              {availableChannels.map((channel) => {
                const info = channelInfo[channel.type]
                const Icon = info?.icon || FiBell
                return (
                  <button
                    key={channel.type}
                    type="button"
                    onClick={() => onTypeChange(channel.type)}
                    className={`p-3 rounded-lg border text-center transition-colors ${
                      selectedType === channel.type
                        ? 'border-cyber-primary bg-cyber-primary/10 text-cyber-primary'
                        : 'border-cyber-primary/20 text-gray-400 hover:border-cyber-primary/40'
                    }`}
                  >
                    <Icon className={`mx-auto mb-1 ${info?.color}`} />
                    <span className="text-xs">{channel.name}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div>
            <label className="block text-sm text-gray-400 mb-2">Channel Name</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., SOC Slack Channel"
              className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              required
            />
          </div>

          {currentChannel?.config_fields.map((field) => (
            <div key={field}>
              <label className="block text-sm text-gray-400 mb-2">
                {field.replace(/_/g, ' ').replace(/\b\w/g, (l) => l.toUpperCase())}
              </label>
              <input
                type={field.includes('token') || field.includes('key') || field.includes('password') ? 'password' : 'text'}
                value={config[field] || ''}
                onChange={(e) => setConfig({ ...config, [field]: e.target.value })}
                placeholder={`Enter ${field}`}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
                required
              />
            </div>
          ))}

          <div className="flex gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="flex-1 px-4 py-2 bg-cyber-dark rounded-lg text-gray-300 hover:bg-cyber-primary/10"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isLoading}
              className="flex-1 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-50"
            >
              {isLoading ? 'Creating...' : 'Create Channel'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}