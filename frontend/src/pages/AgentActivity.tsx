import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiCheckCircle, FiClock, FiAlertTriangle, FiTrendingUp, FiChevronRight, FiEye } from 'react-icons/fi'
import api from '../lib/api'

interface AgentSession {
  id: string
  alert_title: string
  alert_id: string
  status: 'done' | 'awaiting_approval' | 'in_progress' | 'failed'
  severity: 'low' | 'medium' | 'high' | 'critical'
  turns: number
  created_at: string
  updated_at: string
  summary?: string
  actions_taken?: string[]
  conclusion?: string
}

interface SessionStats {
  active_investigations: number
  alerts_handled_today: number
  avg_time_minutes: number
  success_rate: number
}

const statusConfig: Record<string, { emoji: string; color: string; label: string }> = {
  done: { emoji: '✅', color: 'bg-green-500/20 text-green-400 border-green-500/30', label: 'Done' },
  awaiting_approval: { emoji: '⏳', color: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30', label: 'Awaiting Approval' },
  in_progress: { emoji: '🔄', color: 'bg-blue-500/20 text-blue-400 border-blue-500/30', label: 'In Progress' },
  failed: { emoji: '❌', color: 'bg-red-500/20 text-red-400 border-red-500/30', label: 'Failed' },
}

const severityColors: Record<string, string> = {
  low: 'bg-green-500/20 text-green-400',
  medium: 'bg-yellow-500/20 text-yellow-400',
  high: 'bg-orange-500/20 text-orange-400',
  critical: 'bg-red-500/20 text-red-400',
}

export default function AgentActivity() {
  const [selectedSession, setSelectedSession] = useState<AgentSession | null>(null)

  const { data: sessions, isLoading: sessionsLoading, error: sessionsError } = useQuery<AgentSession[]>({
    queryKey: ['agent-sessions'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/agent/sessions')
        return res.data
      } catch {
        return []
      }
    },
    refetchInterval: 30000,
  })

  const { data: stats } = useQuery<SessionStats>({
    queryKey: ['agent-stats'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/agent/stats')
        return res.data
      } catch {
        return null
      }
    },
  })

  const statCards = [
    { label: 'Active Investigations', value: stats?.active_investigations ?? 0, icon: FiActivity, color: 'text-cyber-primary', bgColor: 'bg-cyber-primary/10' },
    { label: "Today's Alerts Handled", value: stats?.alerts_handled_today ?? 0, icon: FiAlertTriangle, color: 'text-yellow-400', bgColor: 'bg-yellow-500/10' },
    { label: 'Avg Time (min)', value: stats?.avg_time_minutes ?? 0, icon: FiClock, color: 'text-blue-400', bgColor: 'bg-blue-500/10' },
    { label: 'Success Rate', value: `${(stats?.success_rate ?? 0).toFixed(1)}%`, icon: FiTrendingUp, color: 'text-green-400', bgColor: 'bg-green-500/10' },
  ]

  if (sessionsLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-cyber-primary text-lg">Loading agent activity...</div>
      </div>
    )
  }

  if (sessionsError) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-red-400 text-lg">Failed to load agent sessions</div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Agent Activity</h1>
        <div className="flex items-center gap-2 text-sm text-gray-500">
          <FiClock className="text-cyber-primary" />
          <span>Auto-refreshes every 30s</span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map(({ label, value, icon: Icon, color, bgColor }) => (
          <div key={label} className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
            <div className="flex items-center gap-3">
              <div className={`p-2 rounded-lg ${bgColor}`}>
                <Icon className={`text-xl ${color}`} />
              </div>
              <div>
                <p className="text-sm text-gray-500">{label}</p>
                <p className="text-xl font-semibold text-gray-200">{value}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className={`${selectedSession ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
            <div className="px-4 py-3 border-b border-cyber-primary/10 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-gray-200">Investigation Sessions</h3>
              <span className="text-xs text-gray-500">{sessions?.length || 0} total</span>
            </div>

            {sessions && sessions.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="text-xs text-gray-500 border-b border-cyber-primary/10">
                      <th className="text-left px-4 py-2 font-medium">Time</th>
                      <th className="text-left px-4 py-2 font-medium">Alert</th>
                      <th className="text-left px-4 py-2 font-medium">Status</th>
                      <th className="text-left px-4 py-2 font-medium">Severity</th>
                      <th className="text-left px-4 py-2 font-medium">Turns</th>
                      <th className="text-right px-4 py-2 font-medium">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((session) => {
                      const status = statusConfig[session.status] || statusConfig.in_progress
                      return (
                        <tr
                          key={session.id}
                          className={`border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors cursor-pointer ${
                            selectedSession?.id === session.id ? 'bg-cyber-primary/10' : ''
                          }`}
                          onClick={() => setSelectedSession(session)}
                        >
                          <td className="px-4 py-3 text-xs text-gray-400">
                            {new Date(session.created_at).toLocaleString()}
                          </td>
                          <td className="px-4 py-3 text-sm text-gray-200 max-w-xs truncate">
                            {session.alert_title}
                          </td>
                          <td className="px-4 py-3">
                            <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs border ${status.color}`}>
                              {status.emoji} {status.label}
                            </span>
                          </td>
                          <td className="px-4 py-3">
                            <span className={`px-2 py-0.5 rounded text-xs ${severityColors[session.severity] || severityColors.medium}`}>
                              {session.severity}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-sm text-gray-400">{session.turns}</td>
                          <td className="px-4 py-3 text-right">
                            <button
                              onClick={(e) => { e.stopPropagation(); setSelectedSession(session) }}
                              className="text-cyber-primary hover:text-cyber-primary/80 transition-colors"
                            >
                              <FiEye className="text-lg" />
                            </button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="flex items-center justify-center py-12 text-gray-500 text-sm">
                <FiCheckCircle className="mr-2" />
                No agent sessions found
              </div>
            )}
          </div>
        </div>

        {selectedSession && (
          <div className="lg:col-span-1">
            <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4 sticky top-4">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-gray-200">Session Detail</h3>
                <button
                  onClick={() => setSelectedSession(null)}
                  className="text-gray-500 hover:text-gray-300 text-sm"
                >
                  Close
                </button>
              </div>

              <div className="space-y-4">
                <div>
                  <label className="text-xs text-gray-500 uppercase">Alert</label>
                  <p className="text-sm text-gray-200 mt-1">{selectedSession.alert_title}</p>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Status</label>
                    <div className="mt-1">
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs border ${statusConfig[selectedSession.status]?.color}`}>
                        {statusConfig[selectedSession.status]?.emoji} {statusConfig[selectedSession.status]?.label}
                      </span>
                    </div>
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Severity</label>
                    <div className="mt-1">
                      <span className={`px-2 py-0.5 rounded text-xs ${severityColors[selectedSession.severity] || severityColors.medium}`}>
                        {selectedSession.severity}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Turns</label>
                    <p className="text-sm text-gray-200 mt-1">{selectedSession.turns}</p>
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Created</label>
                    <p className="text-sm text-gray-200 mt-1">
                      {new Date(selectedSession.created_at).toLocaleTimeString()}
                    </p>
                  </div>
                </div>

                {selectedSession.summary && (
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Summary</label>
                    <p className="text-sm text-gray-300 mt-1 bg-cyber-dark p-3 rounded border border-cyber-primary/10">
                      {selectedSession.summary}
                    </p>
                  </div>
                )}

                {selectedSession.actions_taken && selectedSession.actions_taken.length > 0 && (
                  <div>
                    <label className="text-xs text-gray-500 uppercase mb-1 block">Actions Taken</label>
                    <div className="space-y-1.5">
                      {selectedSession.actions_taken.map((action, i) => (
                        <div key={i} className="flex items-start gap-2 text-xs">
                          <FiChevronRight className="text-cyber-primary mt-0.5 shrink-0" />
                          <span className="text-gray-300">{action}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {selectedSession.conclusion && (
                  <div>
                    <label className="text-xs text-gray-500 uppercase">Conclusion</label>
                    <p className="text-sm text-gray-300 mt-1">{selectedSession.conclusion}</p>
                  </div>
                )}

                <div className="pt-3 border-t border-cyber-primary/10">
                  <div className="text-xs text-gray-500">
                    ID: <span className="font-mono text-gray-400">{selectedSession.id}</span>
                  </div>
                  <div className="text-xs text-gray-500 mt-1">
                    Updated: <span className="text-gray-400">{new Date(selectedSession.updated_at).toLocaleString()}</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}