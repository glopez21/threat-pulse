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
  FiCheckCircle,
  FiXCircle,
  FiActivity,
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { alertingApi } from '../lib/api'
import { handleApiError } from '../types/api'
import AnalyzeForwardModal from '../components/AnalyzeForwardModal'
import type {
  AlertRecord,
  ChannelConfig,
  NotificationStats,
  AvailableChannelType,
  AlertSeverity,
  ChannelType,
  ChannelCreateRequest,
} from '../types/api'

/** Severity badge colors */
const severityColors: Record<AlertSeverity, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-400 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
}

const analystStatusColors: Record<string, string> = {
  open: 'text-red-400 bg-red-500/10',
  in_review: 'text-yellow-400 bg-yellow-500/10',
  analyzed: 'text-cyber-primary bg-cyber-primary/10',
  resolved: 'text-green-400 bg-green-500/10',
}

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
  const [modalTarget, setModalTarget] = useState<{
    alert: AlertRecord
    mode: 'analyze' | 'forward'
  } | null>(null)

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
      const res = await alertingApi.get('/api/v1/alerts/?page=1&per_page=200')
      return toArray<AlertRecord>(res.data, 'alerts')
    },
    refetchInterval: 30000,
  })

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

  /** Analyze alert mutation */
  const analyzeAlert = useMutation({
    mutationFn: async ({ id, status, analyst, notes }: { id: number; status: string; analyst: string; notes: string }) => {
      const res = await alertingApi.patch(`/api/v1/alerts/${id}/analyze`, {
        status,
        analyst,
        notes,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Alert analyzed')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
    },
    onError: (error) => handleApiError(error),
  })

  /** Forward alert to Augur mutation */
  const forwardAlert = useMutation({
    mutationFn: async ({ id, analyst, notes }: { id: number; analyst: string; notes: string }) => {
      const res = await alertingApi.post(`/api/v1/alerts/${id}/forward-augur`, {
        analyst,
        notes,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Alert forwarded to Augur')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['alerting-alerts'] })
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

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <StatCard
          icon={FiActivity}
          label="Alerts (returned)"
          value={alertStats.total}
          color="text-blue-400"
          bgColor="bg-blue-500/10"
        />
        <StatCard
          icon={FiAlertCircle}
          label="High / Critical"
          value={alertStats.high}
          color="text-red-400"
          bgColor="bg-red-500/10"
        />
        <StatCard
          icon={FiBell}
          label="Critical"
          value={alertStats.critical}
          color="text-orange-400"
          bgColor="bg-orange-500/10"
        />
        <StatCard
          icon={FiCheckCircle}
          label="Notifications Sent"
          value={stats?.sent ?? 0}
          color="text-green-400"
          bgColor="bg-green-500/10"
        />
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
          {alertsLoading ? (
            <div className="text-center py-8 text-gray-500">Loading alerts...</div>
          ) : (alerts ?? []).length === 0 ? (
            <div className="text-center py-8 text-gray-500 bg-cyber-darker rounded-lg">
              No alerts recorded yet.
            </div>
          ) : (
            <div className="space-y-2">
              {(alerts ?? []).map((alert) => (
                <div
                  key={alert.id}
                  className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 flex flex-wrap items-start gap-x-6 gap-y-1"
                >
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded text-xs border mt-0.5 ${severityColors[alert.severity]}`}
                  >
                    {alert.severity.toUpperCase()}
                  </span>
                  <div className="flex-1 min-w-[240px]">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="font-semibold text-gray-200">{alert.title}</h3>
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
                        {ago(alert.created_at)}
                      </span>
                      {alert.analyst && (
                        <span>
                          Analyst: <span className="text-cyber-primary">{alert.analyst}</span>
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
                    <span
                      className={`px-2 py-0.5 rounded text-xs ${analystStatusColors[alert.status || 'open'] || 'text-gray-400 bg-gray-500/10'}`}
                    >
                      {alert.status || 'open'}
                    </span>
                    {alert.forwarded_to_augur && (
                      <span className="text-[10px] text-cyber-secondary">To Augur</span>
                    )}
                    <div className="flex gap-1">
                      <button
                        onClick={() => setModalTarget({ alert, mode: 'analyze' })}
                        disabled={analyzeAlert.isPending || forwardAlert.isPending}
                        className="px-2 py-1 bg-cyber-dark rounded text-xs text-cyber-primary hover:bg-cyber-primary/10 disabled:opacity-50"
                      >
                        Analyze
                      </button>
                      <button
                        onClick={() => setModalTarget({ alert, mode: 'forward' })}
                        disabled={forwardAlert.isPending || alert.forwarded_to_augur}
                        className="px-2 py-1 bg-cyber-dark rounded text-xs text-cyber-secondary hover:bg-cyber-secondary/10 disabled:opacity-50"
                      >
                        Forward
                      </button>
                    </div>
                  </div>
                </div>
              ))}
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

      {/* Analyze / Forward Modal */}
      {modalTarget && (
        <AnalyzeForwardModal
          isOpen={!!modalTarget}
          mode={modalTarget.mode}
          itemLabel={`alert #${modalTarget.alert.id}`}
          currentStatus={modalTarget.alert.status || 'open'}
          onAnalyze={(status, analyst, notes) =>
            analyzeAlert.mutate({ id: modalTarget.alert.id, status, analyst, notes })
          }
          onForward={(analyst, notes) =>
            forwardAlert.mutate({ id: modalTarget.alert.id, analyst, notes })
          }
          onClose={() => setModalTarget(null)}
          isBusy={analyzeAlert.isPending || forwardAlert.isPending}
        />
      )}
    </div>
  )
}

/** Stat Card Component */
function StatCard({
  icon: Icon,
  label,
  value,
  color,
  bgColor,
}: {
  icon: typeof FiBell
  label: string
  value: string | number
  color: string
  bgColor: string
}) {
  return (
    <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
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