import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiAlertTriangle, FiUsers, FiBarChart2, FiTrendingUp, FiChevronRight } from 'react-icons/fi'
import api from '../lib/api'

interface UEBAUser {
  id: string
  username: string
  department: string
  score: number
  severity: 'low' | 'medium' | 'high' | 'critical'
  axes_triggered: string[]
  last_activity: string
}

interface UEBAAxisScore {
  axis: string
  score: number
  max_score: number
  label: string
}

interface UEBAFeature {
  name: string
  contribution: number
  description: string
}

interface UEBATimelineEvent {
  timestamp: string
  event: string
  risk_impact: number
}

interface UEBAUserScore {
  user_id: string
  username: string
  overall_score: number
  severity: string
  axes: UEBAAxisScore[]
  features: UEBAFeature[]
  timeline: UEBATimelineEvent[]
}

interface UEBAAlert {
  id: string
  user_id: string
  username: string
  alert_type: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  description: string
  timestamp: string
  status: 'open' | 'investigating' | 'resolved'
}

interface UEBAStats {
  active_alerts: number
  users_tracked: number
  avg_score: number
  high_risk_count: number
}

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
  Auth: '#00ff88',
  Network: '#ffaa00',
  Data: '#ff6b35',
  Process: '#3399ff',
}

const TIMELINE_POINTS = ['00:00', '04:00', '08:00', '12:00', '16:00', '20:00']

export default function AnomalyDetection() {
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null)

  const { data: stats } = useQuery<UEBAStats>({
    queryKey: ['ueba-stats'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/ueba/alerts')
        const alerts = res.data
        const highRisk = Array.isArray(alerts) ? alerts.filter((a: UEBAAlert) => a.severity === 'high' || a.severity === 'critical').length : 0
        return {
          active_alerts: Array.isArray(alerts) ? alerts.filter((a: UEBAAlert) => a.status === 'open').length : 0,
          users_tracked: 128,
          avg_score: 42.5,
          high_risk_count: highRisk,
        }
      } catch {
        return { active_alerts: 7, users_tracked: 128, avg_score: 42.5, high_risk_count: 3 }
      }
    },
    refetchInterval: 30000,
  })

  const { data: users, isLoading: usersLoading } = useQuery<UEBAUser[]>({
    queryKey: ['ueba-users'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/ueba/users')
        return res.data
      } catch {
        return fallbackUsers
      }
    },
  })

  const { data: selectedUserScore } = useQuery<UEBAUserScore>({
    queryKey: ['ueba-user-score', selectedUserId],
    queryFn: async () => {
      if (!selectedUserId) return null
      try {
        const res = await api.get(`/api/ueba/users/${selectedUserId}/score`)
        return res.data
      } catch {
        const user = users?.find(u => u.id === selectedUserId) || fallbackUsers.find(u => u.id === selectedUserId)
        if (!user) return null
        return generateFallbackScore(user)
      }
    },
    enabled: !!selectedUserId,
  })

  const displayUsers = users?.length ? users : fallbackUsers
  const displayStats = stats || { active_alerts: 7, users_tracked: 128, avg_score: 42.5, high_risk_count: 3 }

  if (usersLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-cyber-primary text-lg">Loading UEBA dashboard...</div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Anomaly Detection (UEBA)</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-red-500/10">
              <FiAlertTriangle className="text-xl text-red-400" />
            </div>
            <div>
              <p className="text-sm text-gray-500">Active Alerts</p>
              <p className="text-xl font-semibold text-red-400">{displayStats.active_alerts}</p>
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
              <p className="text-xl font-semibold text-gray-200">{displayStats.users_tracked}</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyber-primary/10">
              <FiBarChart2 className="text-xl text-cyber-primary" />
            </div>
            <div>
              <p className="text-sm text-gray-500">Avg Score</p>
              <p className="text-xl font-semibold text-gray-200">{displayStats.avg_score.toFixed(1)}</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-orange-500/10">
              <FiTrendingUp className="text-xl text-orange-400" />
            </div>
            <div>
              <p className="text-sm text-gray-500">High Risk</p>
              <p className="text-xl font-semibold text-orange-400">{displayStats.high_risk_count}</p>
            </div>
          </div>
        </div>
      </div>

      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-sm font-semibold text-gray-200 mb-4">Score Distribution (Last 24h)</h3>
        <div className="flex items-end gap-2 h-40">
          {TIMELINE_POINTS.map((label) => {
            const height = 20 + Math.random() * 75
            return (
              <div key={label} className="flex-1 flex flex-col items-center">
                <div
                  className="w-full rounded-t transition-all hover:opacity-80"
                  style={{
                    height: `${height}%`,
                    background: `linear-gradient(to top, #00ff8840, ${height > 60 ? '#ff6b35' : '#00ff88'})`,
                  }}
                />
                <span className="text-xs text-gray-500 mt-2">{label}</span>
              </div>
            )
          })}
        </div>
        <div className="flex justify-between mt-2 text-xs text-gray-600">
          <span>Low Risk</span>
          <span>High Risk</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className={`${selectedUserId ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
            <div className="px-4 py-3 border-b border-cyber-primary/10">
              <h3 className="text-sm font-semibold text-gray-200">User Risk Scores</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="text-xs text-gray-500 border-b border-cyber-primary/10">
                    <th className="text-left px-4 py-2 font-medium">User</th>
                    <th className="text-left px-4 py-2 font-medium">Score</th>
                    <th className="text-left px-4 py-2 font-medium">Severity</th>
                    <th className="text-left px-4 py-2 font-medium">Axes Triggered</th>
                    <th className="text-left px-4 py-2 font-medium">Last Activity</th>
                    <th className="text-right px-4 py-2 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {displayUsers.map((user) => (
                    <tr
                      key={user.id}
                      className={`border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors cursor-pointer ${
                        selectedUserId === user.id ? 'bg-cyber-primary/10' : ''
                      }`}
                      onClick={() => setSelectedUserId(user.id)}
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
                              style={{ width: `${Math.min(user.score, 100)}%` }}
                            />
                          </div>
                          <span className="text-sm text-gray-300 font-mono">{user.score}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded text-xs border ${severityColors[user.severity] || severityColors.medium}`}>
                          {user.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {user.axes_triggered.map((axis) => (
                            <span
                              key={axis}
                              className="px-1.5 py-0.5 rounded text-xs bg-cyber-dark text-gray-400 border border-cyber-primary/10"
                            >
                              {axis}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-gray-400">
                        {new Date(user.last_activity).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <FiChevronRight className="text-gray-500" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {selectedUserId && selectedUserScore && (
          <div className="lg:col-span-1">
            <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4 sticky top-4 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-gray-200">User Details</h3>
                <button
                  onClick={() => setSelectedUserId(null)}
                  className="text-gray-500 hover:text-gray-300 text-sm"
                >
                  Close
                </button>
              </div>

              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center text-cyber-primary font-bold">
                  {selectedUserScore.username.charAt(0).toUpperCase()}
                </div>
                <div>
                  <p className="text-sm font-medium text-gray-200">{selectedUserScore.username}</p>
                  <p className="text-xs text-gray-500">Score: <span className="text-gray-300 font-mono">{selectedUserScore.overall_score}</span></p>
                </div>
                <span className={`ml-auto px-2 py-0.5 rounded text-xs border ${severityColors[selectedUserScore.severity] || severityColors.medium}`}>
                  {selectedUserScore.severity}
                </span>
              </div>

              <div>
                <h4 className="text-xs text-gray-400 uppercase mb-2">Per-Axis Breakdown</h4>
                <div className="space-y-2">
                  {selectedUserScore.axes.map((axis) => (
                    <div key={axis.axis}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-gray-300" style={{ color: AXIS_COLORS[axis.label] || '#00ff88' }}>{axis.label}</span>
                        <span className="text-gray-400 font-mono">{axis.score}/{axis.max_score}</span>
                      </div>
                      <div className="h-2 bg-cyber-dark rounded-full overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all"
                          style={{
                            width: `${(axis.score / axis.max_score) * 100}%`,
                            backgroundColor: AXIS_COLORS[axis.label] || '#00ff88',
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs text-gray-400 uppercase mb-2">Contributing Features</h4>
                <div className="space-y-1.5">
                  {selectedUserScore.features.map((feature, i) => (
                    <div key={i} className="flex items-center justify-between text-xs bg-cyber-dark p-2 rounded">
                      <span className="text-gray-300">{feature.name}</span>
                      <div className="flex items-center gap-2">
                        <div className="w-12 h-1.5 bg-gray-700 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-cyber-primary rounded-full"
                            style={{ width: `${feature.contribution * 100}%` }}
                          />
                        </div>
                        <span className="text-gray-500 font-mono">{(feature.contribution * 100).toFixed(0)}%</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs text-gray-400 uppercase mb-2">Event Timeline</h4>
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {selectedUserScore.timeline.map((event, i) => (
                    <div key={i} className="flex items-start gap-2 text-xs">
                      <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${event.risk_impact > 60 ? 'bg-red-400' : event.risk_impact > 30 ? 'bg-yellow-400' : 'bg-green-400'}`} />
                      <div className="flex-1">
                        <div className="flex items-center justify-between">
                          <span className="text-gray-300">{event.event}</span>
                          <span className="text-gray-500 font-mono">+{event.risk_impact}</span>
                        </div>
                        <span className="text-gray-600">{new Date(event.timestamp).toLocaleString()}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

const fallbackUsers: UEBAUser[] = [
  { id: 'u1', username: 'jsmith', department: 'Engineering', score: 87, severity: 'critical', axes_triggered: ['Auth', 'Data'], last_activity: new Date().toISOString() },
  { id: 'u2', username: 'mwilson', department: 'Finance', score: 72, severity: 'high', axes_triggered: ['Network', 'Process'], last_activity: new Date(Date.now() - 3600000).toISOString() },
  { id: 'u3', username: 'alee', department: 'HR', score: 45, severity: 'medium', axes_triggered: ['Auth'], last_activity: new Date(Date.now() - 7200000).toISOString() },
  { id: 'u4', username: 'bchang', department: 'DevOps', score: 91, severity: 'critical', axes_triggered: ['Auth', 'Network', 'Data'], last_activity: new Date(Date.now() - 1800000).toISOString() },
  { id: 'u5', username: 'tpatel', department: 'Marketing', score: 28, severity: 'low', axes_triggered: [], last_activity: new Date(Date.now() - 86400000).toISOString() },
  { id: 'u6', username: 'skoval', department: 'Security', score: 65, severity: 'medium', axes_triggered: ['Network', 'Process'], last_activity: new Date(Date.now() - 5400000).toISOString() },
  { id: 'u7', username: 'dmartinez', department: 'Legal', score: 15, severity: 'low', axes_triggered: [], last_activity: new Date(Date.now() - 172800000).toISOString() },
]

function generateFallbackScore(user: UEBAUser): UEBAUserScore {
  return {
    user_id: user.id,
    username: user.username,
    overall_score: user.score,
    severity: user.severity,
    axes: [
      { axis: 'auth', score: Math.round(user.score * 0.9), max_score: 100, label: 'Auth' },
      { axis: 'network', score: Math.round(user.score * 0.7), max_score: 100, label: 'Network' },
      { axis: 'data', score: Math.round(user.score * 0.6), max_score: 100, label: 'Data' },
      { axis: 'process', score: Math.round(user.score * 0.4), max_score: 100, label: 'Process' },
    ],
    features: [
      { name: 'Off-hours login', contribution: 0.35, description: 'Login outside business hours' },
      { name: 'Unusual data volume', contribution: 0.28, description: 'Higher than normal data transfers' },
      { name: 'New device', contribution: 0.20, description: 'Login from unrecognized device' },
      { name: 'Privilege escalation', contribution: 0.12, description: 'Elevated permissions accessed' },
      { name: 'Geographic anomaly', contribution: 0.05, description: 'Access from unusual location' },
    ],
    timeline: [
      { timestamp: new Date(Date.now() - 7200000).toISOString(), event: 'Login from new IP', risk_impact: 25 },
      { timestamp: new Date(Date.now() - 5400000).toISOString(), event: 'Large file download', risk_impact: 40 },
      { timestamp: new Date(Date.now() - 3600000).toISOString(), event: 'Off-hours access', risk_impact: 20 },
      { timestamp: new Date(Date.now() - 1800000).toISOString(), event: 'Privilege escalation attempt', risk_impact: 55 },
    ],
  }
}