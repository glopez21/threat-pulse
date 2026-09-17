import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  FiAlertTriangle,
  FiUsers,
  FiActivity,
  FiChevronRight,
  FiArrowUpRight,
  FiClock,
  FiTrello,
} from 'react-icons/fi'
import api from '../lib/api'
import UEBATriageModal, { type UEBADetectionWorkflow } from '../components/UEBATriageModal'

interface UEBAUser {
  id: string
  username: string
  department: string
  score: number
  severity: 'low' | 'medium' | 'high' | 'critical'
  axes_triggered: string[]
  last_activity: string
}

interface UEBADetection {
  id: string
  user_id: string
  timestamp: string
  score: number
  severity: 'low' | 'medium' | 'high' | 'critical'
  title: string
  detail: string
  evidence: Record<string, number>
  recommended_action: string
  status: string
  rule_name: string
  axis: string
  analyst?: string | null
  analyst_notes?: string | null
  analyzed_at?: string | null
  assigned_to?: string | null
  assigned_at?: string | null
  resolved_at?: string | null
  deferred_at?: string | null
  deferred_to?: string | null
  reopened_at?: string | null
}

interface UEBAUserScore {
  user_id: string
  axis: string
  score: number
  features: Record<string, number>
  timestamp: string
}

interface UEBAAlertsResponse {
  alerts: UEBADetection[]
  total?: number
  page?: number
  per_page?: number
}

interface UEBAUsersResponse {
  users: UEBAUser[]
  total?: number
}

const detectionStatusLabels: Record<string, { label: string; color: string }> = {
  open: { label: 'Open', color: 'text-red-400 bg-red-500/10' },
  triaged: { label: 'Triaged', color: 'text-yellow-400 bg-yellow-500/10' },
  assigned: { label: 'Assigned', color: 'text-cyan-400 bg-cyan-500/10' },
  resolving: { label: 'Resolving', color: 'text-blue-400 bg-blue-500/10' },
  resolved: { label: 'Resolved', color: 'text-green-400 bg-green-500/10' },
  reopened: { label: 'Reopened', color: 'text-red-400 bg-red-500/10' },
  deferred: { label: 'Deferred', color: 'text-amber-400 bg-amber-500/10' },
}

/** Lifecycle transition map (mirror of backend lifecycle.py). */
const DETECTION_ALLOWED_TRANSITIONS: Record<string, string[]> = {
  open: ['triaged', 'resolving', 'resolved', 'reopened', 'deferred'],
  triaged: ['assigned', 'resolving', 'resolved', 'reopened', 'open', 'deferred'],
  assigned: ['resolving', 'resolved', 'triaged', 'deferred'],
  resolving: ['resolved', 'triaged', 'deferred'],
  resolved: ['reopened'],
  reopened: ['triaged', 'resolving', 'resolved', 'deferred'],
  deferred: ['triaged', 'resolving', 'resolved', 'reopened'],
}

const DETECTION_LIFE_CYCLE: string[] = [
  'open',
  'triaged',
  'assigned',
  'resolving',
  'resolved',
  'reopened',
  'deferred',
]

const severityColors: Record<string, string> = {
  low: 'bg-green-500/20 text-green-400 border-green-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
}

const severityBgColors: Record<string, string> = {
  low: 'bg-green-500',
  medium: 'bg-yellow-500',
  high: 'bg-orange-500',
  critical: 'bg-red-500',
}

const AXIS_COLORS: Record<string, string> = {
  auth: '#00ff88',
  network: '#ffaa00',
  data: '#ff6b35',
  process: '#3399ff',
}

function formatNum(value: number): string {
  if (value == null || !isFinite(Number(value))) return '0'
  const n = Number(value)
  return Math.abs(n % 1) < 0.0005 ? String(Math.round(n)) : n.toFixed(3)
}

function evLabel(key: string): string {
  return key
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (l) => l.toUpperCase())
}

function ago(ts: string): string {
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000)
  if (s < 60) return `${Math.round(s)}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}

export default function AnomalyDetection() {
  const queryClient = useQueryClient()
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [triageTarget, setTriageTarget] = useState<UEBADetection | null>(null)

  const { data: detectionsResp, isLoading: detectionsLoading } = useQuery<UEBAAlertsResponse>({
    queryKey: ['ueba-detections'],
    queryFn: async () => (await api.get('/api/ueba/alerts')).data,
    refetchInterval: 30000,
  })

  const { data: usersResp, isLoading: usersLoading } = useQuery<UEBAUsersResponse>({
    queryKey: ['ueba-users'],
    queryFn: async () => (await api.get('/api/ueba/users')).data,
    refetchInterval: 30000,
  })

  const { data: selectedUserScore } = useQuery<UEBAUserScore>({
    queryKey: ['ueba-user-score', selectedUserId],
    queryFn: async () => {
      if (!selectedUserId) return null
      return (await api.get(`/api/ueba/users/${selectedUserId}/score`)).data
    },
    enabled: !!selectedUserId,
    refetchInterval: 30000,
  })

  const detections: UEBADetection[] = useMemo(
    () => detectionsResp?.alerts ?? [],
    [detectionsResp],
  )
  const users: UEBAUser[] = useMemo(() => usersResp?.users ?? [], [usersResp])

  const transitionDetection = useMutation({
    mutationFn: async ({
      id,
      status,
      analyst,
      notes,
      assignee,
      deferTo,
    }: {
      id: string
      status: string
      analyst: string
      notes: string
      assignee?: string
      deferTo?: string
    }) => {
      const res = await api.patch(`/api/ueba/alerts/${id}`, {
        status,
        analyst,
        notes,
        assignee,
        deferred_to: deferTo,
      })
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ueba-detections'] })
    },
  })

  const stats = useMemo(() => {
    const open = detections.filter((d) => d.status === 'open').length
    const highRisk = detections.filter(
      (d) => d.severity === 'high' || d.severity === 'critical',
    ).length
    const avg =
      users.length > 0 ? users.reduce((acc, u) => acc + u.score, 0) / users.length : 0
    return { open, highRisk, users: users.length, avg }
  }, [detections, users])

  const filteredDetections = useMemo(
    () =>
      statusFilter === 'all'
        ? detections
        : detections.filter((d) => d.status === statusFilter),
    [detections, statusFilter],
  )

  const sortedDetections = useMemo(
    () =>
      [...filteredDetections]
        .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
        .slice(0, 25),
    [filteredDetections],
  )

  const statusCounts = useMemo(() => {
    const counts = new Map<string, number>()
    for (const d of detections) {
      counts.set(d.status, (counts.get(d.status) ?? 0) + 1)
    }
    return counts
  }, [detections])

  const userDetections = useMemo(
    () =>
      selectedUserId
        ? detections
            .filter((d) => d.user_id === selectedUserId)
            .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
            .slice(0, 10)
        : [],
    [detections, selectedUserId],
  )

  if (usersLoading && detectionsLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-cyber-primary text-lg">Loading detection data...</div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Anomaly Detection (UEBA)</h1>
        <div className="flex items-center gap-2 text-xs text-gray-500">
          <FiClock className="text-sm" />
          <span>Auto-refresh 30s</span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-red-500/10">
              <FiAlertTriangle className="text-xl text-red-400" />
            </div>
            <div>
              <p className="text-sm text-gray-500">Open Detections</p>
              <p className="text-xl font-semibold text-red-400">{stats.open}</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-orange-500/10">
              <FiActivity className="text-xl text-orange-400" />
            </div>
            <div>
              <p className="text-sm text-gray-500">High/Critical</p>
              <p className="text-xl font-semibold text-orange-400">{stats.highRisk}</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-500/10">
              <FiUsers className="text-xl text-blue-400" />
            </div>
            <div>
              <p className="text-sm text-gray-500">Users Tracked</p>
              <p className="text-xl font-semibold text-gray-200">{stats.users}</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyber-primary/10">
              <FiArrowUpRight className="text-xl text-cyber-primary" />
            </div>
            <div>
              <p className="text-sm text-gray-500">Avg Risk Score</p>
              <p className="text-xl font-semibold text-gray-200">{(stats.avg * 100).toFixed(1)}</p>
            </div>
          </div>
        </div>
      </div>

      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
        <div className="px-4 py-3 border-b border-cyber-primary/10">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
              <FiAlertTriangle className="text-red-400" />
              Detection Feed — what was flagged and why
            </h3>
            <span className="text-xs text-gray-500">{sortedDetections.length} shown</span>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              onClick={() => setStatusFilter('all')}
              className={`px-2.5 py-1 rounded text-xs border transition-colors ${
                statusFilter === 'all'
                  ? 'bg-cyber-primary/15 border-cyber-primary/40 text-cyber-primary'
                  : 'border-cyber-primary/10 text-gray-400 hover:text-gray-200'
              }`}
            >
              All · {detections.length}
            </button>
            {DETECTION_LIFE_CYCLE.map((s) => (
              <button
                key={s}
                onClick={() => setStatusFilter(statusFilter === s ? 'all' : s)}
                className={`px-2.5 py-1 rounded text-xs border transition-colors ${
                  statusFilter === s
                    ? 'bg-cyber-primary/15 border-cyber-primary/40 text-cyber-primary'
                    : 'border-cyber-primary/10 text-gray-400 hover:text-gray-200'
                }`}
              >
                {detectionStatusLabels[s].label} · {statusCounts.get(s) ?? 0}
              </button>
            ))}
          </div>
        </div>
        {detectionsLoading ? (
          <div className="px-4 py-10 text-center text-gray-500">Loading detections...</div>
        ) : sortedDetections.length === 0 ? (
          <div className="px-4 py-10 text-center text-gray-500">
            No detections yet. Detections appear here as the UEBA engine flags anomalous behavior.
          </div>
        ) : (
          <div className="divide-y divide-cyber-primary/5">
            {sortedDetections.map((det) => {
              const statusBadge = detectionStatusLabels[det.status] || {
                label: det.status,
                color: 'text-gray-400 bg-gray-500/10',
              }
              return (
                <details key={det.id} className="px-4 py-3 group">
                  <summary className="flex flex-wrap items-center gap-3 cursor-pointer list-none">
                    <span
                      className={`shrink-0 px-2 py-0.5 rounded text-xs border ${severityColors[det.severity] || severityColors.medium}`}
                    >
                      {det.severity.toUpperCase()}
                    </span>
                    <span className="text-sm font-medium text-gray-200">
                      {det.title === 'UEBA anomaly detected' ? 'Anomalous activity' : det.title}
                    </span>
                    <span className="text-xs text-gray-500">
                      user <span className="text-gray-300 font-mono">{det.user_id}</span>
                    </span>
                    <span
                      className="text-xs px-2 py-0.5 rounded bg-cyber-dark text-gray-400"
                      style={{ color: AXIS_COLORS[det.axis] || '#00ff88' }}
                    >
                      {det.axis || 'n/a'}
                    </span>
                    <span className="text-xs text-gray-500">score {det.score.toFixed(3)}</span>
                    {det.status !== 'open' && (
                      <span className={`px-2 py-0.5 rounded text-[11px] ${statusBadge.color}`}>
                        {statusBadge.label}
                      </span>
                    )}
                    <span className="ml-auto flex items-center gap-2">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault()
                          e.stopPropagation()
                          setTriageTarget(det)
                        }}
                        className="flex items-center gap-1.5 px-2.5 py-1 rounded text-xs bg-cyber-primary/15 border border-cyber-primary/40 text-cyber-primary hover:bg-cyber-primary/25 transition-colors"
                      >
                        <FiTrello className="text-sm" />
                        Triage
                      </button>
                      <span className="text-xs text-gray-600 flex items-center gap-1">
                        <FiClock />
                        {ago(det.timestamp)}
                      </span>
                    </span>
                  </summary>
                  <div className="mt-3 grid grid-cols-1 lg:grid-cols-2 gap-4">
                    {(det.detail || det.recommended_action || det.rule_name) && (
                      <div>
                        <p className="text-xs text-gray-500">{det.detail || det.recommended_action || ''}</p>
                        {det.recommended_action && det.detail && (
                          <p className="text-xs text-cyber-primary mt-1">
                            Recommended: {det.recommended_action}
                          </p>
                        )}
                        {det.rule_name && (
                          <span className="inline-block mt-2 text-xs px-2 py-0.5 rounded bg-cyber-primary/10 text-cyber-primary">
                            Rule: {det.rule_name}
                          </span>
                        )}
                      </div>
                    )}
                    <div>
                      <p className="text-xs text-gray-500 mb-1">Key evidence</p>
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(det.evidence || {})
                          .sort((a, b) => Number(b[1]) - Number(a[1]))
                          .slice(0, 8)
                          .map(([k, v]) => (
                            <span
                              key={k}
                              className="text-xs px-2 py-0.5 rounded bg-cyber-dark text-gray-300"
                            >
                              {evLabel(k)}: <span className="font-mono text-cyber-primary">{formatNum(Number(v))}</span>
                            </span>
                          ))}
                      </div>
                    </div>
                  </div>
                </details>
              )
            })}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
            <div className="px-4 py-3 border-b border-cyber-primary/10">
              <h3 className="text-sm font-semibold text-gray-200">User Risk Scores</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="text-xs text-gray-500 border-b border-cyber-primary/10">
                    <th className="text-left px-4 py-2 font-medium">User</th>
                    <th className="text-left px-4 py-2 font-medium">Risk</th>
                    <th className="text-left px-4 py-2 font-medium">Severity</th>
                    <th className="text-left px-4 py-2 font-medium">Axes Triggered</th>
                    <th className="text-left px-4 py-2 font-medium">Last Activity</th>
                    <th className="text-right px-4 py-2 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((user) => (
                    <tr
                      key={user.id}
                      className={`border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors cursor-pointer ${
                        selectedUserId === user.id ? 'bg-cyber-primary/10' : ''
                      }`}
                      onClick={() => setSelectedUserId(selectedUserId === user.id ? null : user.id)}
                    >
                      <td className="px-4 py-3">
                        <div className="text-sm text-gray-200 font-medium">{user.username}</div>
                        <div className="text-xs text-gray-500">{user.department}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <div className="w-20 h-2 bg-cyber-dark rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${severityBgColors[user.severity] || 'bg-yellow-500'}`}
                              style={{ width: `${Math.min(user.score * 100, 100)}%` }}
                            />
                          </div>
                          <span className="text-sm text-gray-300 font-mono">
                            {(user.score * 100).toFixed(1)}
                          </span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded text-xs border ${severityColors[user.severity] || severityColors.medium}`}>
                          {user.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {(user.axes_triggered || []).map((axis) => (
                            <span
                              key={axis}
                              className="px-1.5 py-0.5 rounded text-xs bg-cyber-dark text-gray-400 border border-cyber-primary/10"
                              style={{ color: AXIS_COLORS[axis] || '#aaa' }}
                            >
                              {axis}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-gray-400">
                        {ago(user.last_activity)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <FiChevronRight className={`text-gray-500 ${selectedUserId === user.id ? 'rotate-90' : ''}`} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {selectedUserId && (
          <div className="lg:col-span-1">
            <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4 sticky top-4 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-gray-200">User Detail — {selectedUserId}</h3>
                <button
                  onClick={() => setSelectedUserId(null)}
                  className="text-gray-500 hover:text-gray-300 text-sm"
                >
                  Close
                </button>
              </div>

              {selectedUserScore ? (
                <div className="space-y-4">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center text-cyber-primary font-bold">
                      {selectedUserId.charAt(0).toUpperCase()}
                    </div>
                    <div>
                      <p className="text-sm font-medium text-gray-200">{selectedUserId}</p>
                      <p className="text-xs text-gray-500">
                        Axis: <span className="text-cyber-primary">{selectedUserScore.axis}</span> · Score:{' '}
                        <span className="font-mono text-gray-300">
                          {(selectedUserScore.score * 100).toFixed(1)}
                        </span>
                      </p>
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs text-gray-400 uppercase mb-2">Contributing Features</h4>
                    <div className="space-y-1.5">
                      {Object.entries(selectedUserScore.features || {})
                        .sort((a, b) => Number(b[1]) - Number(a[1]))
                        .map(([k, v]) => {
                          const n = Number(v)
                          const pct = Math.min(Math.abs(n) * 100, 100)
                          return (
                            <div key={k} className="flex items-center justify-between text-xs bg-cyber-dark p-2 rounded">
                              <span className="text-gray-300">{evLabel(k)}</span>
                              <div className="flex items-center gap-2">
                                <div className="w-12 h-1.5 bg-gray-700 rounded-full overflow-hidden">
                                  <div
                                    className="h-full rounded-full"
                                    style={{
                                      width: `${isFinite(pct) ? pct : 0}%`,
                                      backgroundColor: AXIS_COLORS[selectedUserScore.axis] || '#00ff88',
                                    }}
                                  />
                                </div>
                                <span className="text-gray-500 font-mono">{formatNum(n)}</span>
                              </div>
                            </div>
                          )
                        })}
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs text-gray-400 uppercase mb-2">
                      This user's detections ({userDetections.length})
                    </h4>
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {userDetections.length === 0 && (
                        <p className="text-xs text-gray-500">No recorded detections for this user.</p>
                      )}
                      {userDetections.map((det) => (
                        <div
                          key={det.id}
                          className="flex items-start gap-2 text-xs bg-cyber-dark p-2 rounded"
                        >
                          <span
                            className={`mt-0.5 h-2 w-2 shrink-0 rounded-full ${severityBgColors[det.severity] || 'bg-yellow-500'}`}
                          />
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between flex-wrap gap-x-2">
                              <span className="text-gray-300">
                                {det.title === 'UEBA anomaly detected' ? 'Anomalous activity' : det.title}
                                <span className="text-gray-600"> ({det.axis})</span>
                              </span>
                              <span className="text-gray-500 font-mono">{det.score.toFixed(3)}</span>
                            </div>
                            <div className="flex items-center justify-between mt-0.5">
                              <span className="text-gray-600">{ago(det.timestamp)}</span>
                              <span className="text-gray-500">{det.severity}</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <p className="text-sm text-gray-500">Loading score data...</p>
              )}
            </div>
          </div>
        )}
      </div>

      <UEBATriageModal
        isOpen={!!triageTarget}
        detection={triageTarget as unknown as UEBADetectionWorkflow}
        statusOptions={(DETECTION_ALLOWED_TRANSITIONS[triageTarget?.status || 'open'] || []).map(
          (t) => ({
            value: t,
            label: (detectionStatusLabels[t] || { label: t }).label,
          }),
        )}
        onAnalyze={(status, analyst, notes, assignee) => {
          if (!triageTarget) return
          transitionDetection.mutate(
            { id: triageTarget.id, status, analyst, notes, assignee },
            { onSuccess: () => setTriageTarget(null) },
          )
        }}
        onDefer={(status, analyst, notes, deferTo) => {
          if (!triageTarget) return
          transitionDetection.mutate(
            { id: triageTarget.id, status, analyst, notes, deferTo },
            { onSuccess: () => setTriageTarget(null) },
          )
        }}
        onClose={() => setTriageTarget(null)}
        isBusy={transitionDetection.isPending}
      />
    </div>
  )
}