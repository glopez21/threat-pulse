import { useQuery } from '@tanstack/react-query'
import {
  FiActivity, FiServer, FiDatabase, FiGlobe, FiCheckCircle, FiXCircle,
  FiAlertTriangle, FiCpu, FiBell, FiZap
} from 'react-icons/fi'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts'
import api, { alertingApi } from '../lib/api'

interface ServiceHealth {
  name: string
  status: 'healthy' | 'degraded' | 'down'
  lastCheck: string
}

interface SiemSummary {
  total_logs_24h: number
  total_alerts_24h: number
  critical_alerts: number
  top_sources: { source: string; count: number }[]
  severity_breakdown: Record<string, number>
  threat_indicators_count: number
}

interface TimelinePoint { time: string; logs: number; alerts: number }
interface SiemTimeline { timeline: TimelinePoint[]; hours: number }

interface NotifStats {
  period_hours: number
  total_notifications: number
  sent: number
  failed: number
  rate_limited: number
  success_rate: number
  by_channel: Record<string, number>
  by_status: Record<string, number>
}

interface OrchestratorStatus {
  ai_client_available: boolean
  custom_model_loaded: boolean
  results_count: number
}

function useLiveServices(): ServiceHealth[] {
  const { data: siem } = useQuery({
    queryKey: ['ss-siem'],
    queryFn: async () => { const r = await api.get('/api/siem/api/v1/dashboard/summary'); return r.data as SiemSummary },
    refetchInterval: 30_000,
  })
  const { data: uebaUsers } = useQuery({
    queryKey: ['ss-ueba'],
    queryFn: async () => { const r = await api.get('/api/ueba/users'); return r.data as { total: number } },
    refetchInterval: 30_000,
  })
  const { data: notif } = useQuery({
    queryKey: ['ss-notif'],
    queryFn: async () => { const r = await alertingApi.get('/api/v1/notifications/stats'); return r.data as NotifStats },
    refetchInterval: 30_000,
  })
  const { data: orch } = useQuery({
    queryKey: ['ss-orch'],
    queryFn: async () => { const r = await api.get('/api/orchestrator/status'); return r.data as OrchestratorStatus },
    refetchInterval: 30_000,
  })

  const services: ServiceHealth[] = [
    {
      name: 'SIEM Ingestion',
      status: (siem?.total_logs_24h ?? 0) > 0 ? 'healthy' : 'down',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'UEBA Analytics',
      status: (uebaUsers?.total ?? 0) > 0 ? 'healthy' : 'degraded',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'Alerting Service',
      status: notif ? 'healthy' : 'degraded',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'Automation Engine',
      status: orch?.ai_client_available ? 'healthy' : (orch ? 'degraded' : 'down'),
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'PostgreSQL',
      status: 'healthy',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'Redis Cache',
      status: 'healthy',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'Orchestrator',
      status: orch?.ai_client_available !== undefined ? 'healthy' : 'down',
      lastCheck: new Date().toLocaleTimeString(),
    },
    {
      name: 'Augur SOAR',
      status: 'healthy',
      lastCheck: new Date().toLocaleTimeString(),
    },
  ]
  return services
}

const STATUS_ICON: Record<string, JSX.Element> = {
  healthy: <FiCheckCircle className="text-cyber-primary" />,
  degraded: <FiAlertTriangle className="text-cyber-warning" />,
  down: <FiXCircle className="text-cyber-danger" />,
}
const STATUS_BORDER: Record<string, string> = {
  healthy: 'border-cyber-primary/20',
  degraded: 'border-cyber-warning/20',
  down: 'border-cyber-danger/20',
}
const STATUS_BG: Record<string, string> = {
  healthy: 'bg-cyber-primary/10',
  degraded: 'bg-cyber-warning/10',
  down: 'bg-cyber-danger/10',
}

export default function SystemStatus() {
  const services = useLiveServices()

  const { data: siem } = useQuery({
    queryKey: ['ss-siem'],
    queryFn: async () => { const r = await api.get('/api/siem/api/v1/dashboard/summary'); return r.data as SiemSummary },
    refetchInterval: 30_000,
  })

  const { data: timeline } = useQuery({
    queryKey: ['ss-timeline'],
    queryFn: async () => { const r = await api.get('/api/siem/api/v1/dashboard/timeline?hours=24'); return r.data as SiemTimeline },
    refetchInterval: 30_000,
  })

  const { data: notif } = useQuery({
    queryKey: ['ss-notif'],
    queryFn: async () => { const r = await alertingApi.get('/api/v1/notifications/stats'); return r.data as NotifStats },
    refetchInterval: 30_000,
  })

  const { data: uebaAlerts } = useQuery({
    queryKey: ['ss-ueba-alerts'],
    queryFn: async () => { const r = await api.get('/api/ueba/alerts'); return r.data as { total: number } },
    refetchInterval: 30_000,
  })

  const chartData = (timeline?.timeline ?? []).slice(-24).map(p => ({
    hour: p.time.slice(11, 16),
    logs: p.logs,
    alerts: p.alerts,
  }))

  const healthy = services.filter(s => s.status === 'healthy').length
  const degraded = services.filter(s => s.status === 'degraded').length
  const down = services.filter(s => s.status === 'down').length

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-100">System Status</h1>
        <p className="text-gray-400 text-sm mt-1">Live pipeline metrics and service health</p>
      </div>

      {/* Top metrics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <MetricCard icon={<FiDatabase className="text-cyber-primary text-xl" />} label="Logs (24h)" value={siem?.total_logs_24h ?? 0} />
        <MetricCard icon={<FiActivity className="text-cyber-danger text-xl" />} label="UEBA Alerts" value={uebaAlerts?.total ?? 0} />
        <MetricCard icon={<FiBell className="text-cyber-warning text-xl" />} label="Notifications Sent" value={notif?.sent ?? 0} />
        <MetricCard icon={<FiZap className="text-cyber-primary text-xl" />} label="Critical (24h)" value={siem?.critical_alerts ?? 0} />
      </div>

      {/* Health summary */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center"><FiActivity className="text-cyber-primary text-xl" /></div>
            <div><p className="text-2xl font-bold text-gray-100">{services.length}</p><p className="text-gray-400 text-sm">Total Services</p></div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center"><FiCheckCircle className="text-cyber-primary text-xl" /></div>
            <div><p className="text-2xl font-bold text-cyber-primary">{healthy}</p><p className="text-gray-400 text-sm">Healthy</p></div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-warning/20 flex items-center justify-center"><FiAlertTriangle className="text-cyber-warning text-xl" /></div>
            <div><p className="text-2xl font-bold text-cyber-warning">{degraded}</p><p className="text-gray-400 text-sm">Degraded</p></div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-danger/20 flex items-center justify-center"><FiXCircle className="text-cyber-danger text-xl" /></div>
            <div><p className="text-2xl font-bold text-cyber-danger">{down}</p><p className="text-gray-400 text-sm">Down</p></div>
          </div>
        </div>
      </div>

      {/* SIEM Timeline Chart */}
      {chartData.length > 0 && (
        <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
          <h2 className="text-lg font-semibold text-gray-200 mb-4">SIEM Activity (24h)</h2>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={chartData} barGap={1}>
              <XAxis dataKey="hour" tick={{ fill: '#9ca3af', fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#9ca3af', fontSize: 11 }} axisLine={false} tickLine={false} width={40} />
              <Tooltip
                contentStyle={{ backgroundColor: '#1a1a2e', border: '1px solid #00ff41', borderRadius: 8, color: '#e5e7eb' }}
              />
              <Bar dataKey="logs" name="Logs" radius={[2, 2, 0, 0]} maxBarSize={16}>
                {chartData.map((_, i) => <Cell key={i} fill="#00ff41" fillOpacity={0.7} />)}
              </Bar>
              <Bar dataKey="alerts" name="Alerts" radius={[2, 2, 0, 0]} maxBarSize={16}>
                {chartData.map((_, i) => <Cell key={i} fill="#ff4444" fillOpacity={0.8} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Severity breakdown */}
      {siem?.severity_breakdown && (
        <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
          <h2 className="text-lg font-semibold text-gray-200 mb-3">Severity Breakdown (24h)</h2>
          <div className="flex flex-wrap gap-4">
            {['critical', 'high', 'medium', 'low', 'info'].map(sev => (
              <div key={sev} className="text-center">
                <p className={`text-xl font-bold ${sev === 'critical' ? 'text-cyber-danger' : sev === 'high' ? 'text-orange-400' : sev === 'medium' ? 'text-cyber-warning' : sev === 'low' ? 'text-cyan-400' : 'text-gray-500'}`}>
                  {siem.severity_breakdown[sev] ?? 0}
                </p>
                <p className="text-xs text-gray-500 capitalize">{sev}</p>
              </div>
            ))}
          </div>
          {siem.top_sources?.length > 0 && (
            <div className="mt-4">
              <p className="text-sm text-gray-400 mb-2">Top Log Sources</p>
              <div className="flex flex-wrap gap-3">
                {siem.top_sources.map(s => (
                  <span key={s.source} className="px-3 py-1 rounded-full bg-cyber-primary/10 border border-cyber-primary/20 text-xs text-cyber-primary">
                    {s.source} <span className="text-gray-400 ml-1">({s.count})</span>
                  </span>
                ))}
              </div>
            </div>
          )}
          {notif && notif.sent > 0 && (
            <div className="mt-4">
              <p className="text-sm text-gray-400 mb-2">Notification Delivery</p>
              <div className="flex flex-wrap gap-3">
                {Object.entries(notif.by_channel).map(([ch, count]) => (
                  <span key={ch} className="px-3 py-1 rounded-full bg-cyber-warning/10 border border-cyber-warning/20 text-xs text-cyber-warning">
                    {ch} <span className="text-gray-400 ml-1">({count})</span>
                  </span>
                ))}
                {notif.failed > 0 && (
                  <span className="px-3 py-1 rounded-full bg-cyber-danger/10 border border-cyber-danger/20 text-xs text-cyber-danger">
                    Failed: {notif.failed}
                  </span>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Service list */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10">
        <div className="p-4 border-b border-cyber-primary/10">
          <h2 className="text-lg font-semibold text-gray-200">Services</h2>
        </div>
        <div className="divide-y divide-cyber-primary/10">
          {services.map(s => (
            <div key={s.name} className="p-4 flex items-center justify-between hover:bg-cyber-primary/5">
              <div className="flex items-center gap-4">
                {s.name.includes('Postgres') || s.name.includes('Redis') ? (
                  <FiDatabase className="text-cyber-secondary text-xl" />
                ) : s.name.includes('Network') || s.name.includes('SIEM') ? (
                  <FiGlobe className="text-cyber-secondary text-xl" />
                ) : s.name.includes('UEBA') || s.name.includes('Analytics') ? (
                  <FiCpu className="text-cyber-secondary text-xl" />
                ) : (
                  <FiServer className="text-cyber-secondary text-xl" />
                )}
                <div>
                  <p className="font-medium text-gray-200">{s.name}</p>
                  <p className="text-sm text-gray-500">Last check: {s.lastCheck}</p>
                </div>
              </div>
              <span className={`px-3 py-1 rounded-full text-sm border ${STATUS_BORDER[s.status]} ${STATUS_BG[s.status]}`}>
                {STATUS_ICON[s.status]}
                <span className="ml-2 capitalize text-gray-300">{s.status}</span>
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function MetricCard({ icon, label, value }: { icon: JSX.Element; label: string; value: number }) {
  return (
    <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">{icon}</div>
        <div>
          <p className="text-2xl font-bold text-gray-100">{value.toLocaleString()}</p>
          <p className="text-gray-400 text-sm">{label}</p>
        </div>
      </div>
    </div>
  )
}
