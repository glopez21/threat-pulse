import React, { useMemo, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar, PieChart, Pie, Cell } from 'recharts'
import { FiAlertTriangle, FiShield, FiActivity, FiClock, FiPlay, FiAlertCircle, FiExternalLink, FiMonitor, FiLock, FiDownload, FiGlobe, FiSearch, FiXOctagon, FiTarget, FiRefreshCw, FiCheckCircle, FiSend, FiEye } from 'react-icons/fi'
import { useNavigate } from 'react-router-dom'
import toast from 'react-hot-toast'
import api, { wazuhApi } from '../lib/api'
import { DashboardStats } from '../types/api'
import Modal from '../components/Modal'

const severityColors: Record<string, string> = {
  low: '#00ff88',
  medium: '#ffaa00',
  high: '#ff6b35',
  critical: '#ff3366',
}

type ModalType = 'correlation' | 'critical' | 'vulnerabilities' | 'endpoints'

export default function Dashboard() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [activeModal, setActiveModal] = useState<ModalType | null>(null)
  const [globalSearch, setGlobalSearch] = useState('')

  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault()
    if (globalSearch.trim()) {
      navigate(`/threat-intel?search=${encodeURIComponent(globalSearch.trim())}`)
    }
  }

  const { data: wazuhStats } = useQuery({
    queryKey: ['wazuh-stats'],
    queryFn: async () => {
      try {
        const res = await wazuhApi.get('/stats')
        return res.data
      } catch {
        return null
      }
    },
    refetchInterval: 60000,
  })

  const { data: wazuhRecent } = useQuery({
    queryKey: ['wazuh-recent'],
    queryFn: async () => {
      try {
        const res = await wazuhApi.get('/recent?limit=8&min_level=7')
        return res.data.detections || []
      } catch {
        return null
      }
    },
    refetchInterval: 60000,
  })

  const { data: stats } = useQuery<DashboardStats>({
    queryKey: ['dashboard-stats'],
    queryFn: async () => { const res = await api.get('/api/orchestrator/stats'); return res.data },
    refetchInterval: 30000,
  })

  const { data: activity } = useQuery<any[]>({
    queryKey: ['recent-activity'],
    queryFn: async () => { try { const res = await api.get('/api/siem/api/v1/logs?limit=10'); return res.data } catch { return [] } },
    refetchInterval: 30000,
  })

  const { data: news } = useQuery<any[]>({
    queryKey: ['security-news'],
    queryFn: async () => { try { const res = await api.get('/api/twn/api/articles?limit=5'); return res.data } catch { return [] } },
    refetchInterval: 600000,
  })

  const { data: alerts } = useQuery<any[]>({
    queryKey: ['alerts'],
    queryFn: async () => { try { const res = await api.get('/api/v1/alerts?limit=200'); return res.data } catch { return [] } },
    refetchInterval: 30000,
  })

  const { data: vulns, isLoading: vulnsLoading } = useQuery<any>({
    queryKey: ['vulns-dashboard'],
    queryFn: async () => { try { const res = await api.get('/api/vuln/vulnerabilities?per_page=25'); return res.data } catch { return { data: [], total: 0 } } },
    enabled: activeModal === 'vulnerabilities',
  })

  const alertsByHour = useMemo(() => {
    const buckets: { time: string; alerts: number }[] = []
    const now = Date.now()
    const today = new Date()
    today.setHours(0, 0, 0, 0)
    for (let h = 0; h < 24; h++) buckets.push({ time: `${String(h).padStart(2, '0')}:00`, alerts: 0 })
    ;(alerts || []).forEach((al) => {
      const t = new Date(al.timestamp || al.created_at)
      if (t.getTime() >= today.getTime() && t.getTime() <= now) buckets[t.getHours()].alerts += 1
    })
    return buckets
  }, [alerts])

  const alertSeverityData = useMemo(() => {
    const by: Record<string, number> = {}
    ;(alerts || []).forEach((al) => { const s = (al.severity || 'low').toLowerCase(); by[s] = (by[s] || 0) + 1 })
    return [
      { name: 'Critical', value: by.critical || 0, color: severityColors.critical },
      { name: 'High', value: by.high || 0, color: severityColors.high },
      { name: 'Medium', value: by.medium || 0, color: severityColors.medium },
      { name: 'Low', value: by.low || 0, color: severityColors.low },
    ]
  }, [alerts])

  const criticalAlerts = useMemo(() => (alerts || []).filter((a: any) => (a.severity || '').toLowerCase() === 'critical'), [alerts])

  const topAttackers = useMemo(() => {
    const ipCounts: Record<string, { count: number; topRule: string }> = {}
    ;(alerts || []).forEach((al: any) => {
      const ip = al.source_ip
      if (!ip) return
      if (!ipCounts[ip]) ipCounts[ip] = { count: 0, topRule: al.title || al.rule_name || 'Unknown' }
      ipCounts[ip].count += 1
    })
    return Object.entries(ipCounts)
      .map(([ip, v]) => ({ ip, attacks: v.count, type: v.topRule }))
      .sort((a, b) => b.attacks - a.attacks)
      .slice(0, 5)
  }, [alerts])

  const attackTypes = useMemo(() => {
    const ruleCounts: Record<string, number> = {}
    ;(alerts || []).forEach((al: any) => {
      const rule = al.title || al.rule_name || 'Unknown'
      ruleCounts[rule] = (ruleCounts[rule] || 0) + 1
    })
    return Object.entries(ruleCounts)
      .map(([name, count]) => ({ name: name.length > 20 ? name.slice(0, 18) + '…' : name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 7)
  }, [alerts])

  const timeAgo = (iso: string) => {
    const diff = Math.max(0, Date.now() - new Date(iso).getTime())
    const mins = Math.floor(diff / 60000)
    if (mins < 1) return 'just now'
    if (mins < 60) return `${mins}m ago`
    const hrs = Math.floor(mins / 60)
    if (hrs < 24) return `${hrs}h ago`
    return `${Math.floor(hrs / 24)}d ago`
  }

  const levelColor = (level: string) => {
    const l = (level || '').toLowerCase()
    if (l === 'error' || l === 'critical') return 'bg-cyber-danger'
    if (l === 'warn' || l === 'warning') return 'bg-cyber-warning'
    return 'bg-cyber-secondary'
  }

  const severityBadge = (s: string) => {
    const l = (s || '').toLowerCase()
    const cls = l === 'critical' ? 'bg-red-500/20 text-red-400 border-red-500/30'
      : l === 'high' ? 'bg-orange-500/20 text-orange-400 border-orange-500/30'
      : l === 'medium' ? 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30'
      : 'bg-green-500/20 text-green-400 border-green-500/30'
    return <span className={`px-2 py-0.5 rounded text-xs font-medium border ${cls}`}>{s}</span>
  }

  const quickActions = [
    { label: 'View Alerts', icon: FiAlertCircle, action: () => navigate('/alerts'), color: 'bg-cyber-primary hover:bg-cyber-primary/80' },
    { label: 'Run Scan', icon: FiPlay, action: () => navigate('/vulnerabilities'), color: 'bg-cyber-secondary hover:bg-cyber-secondary/80' },
    { label: 'SIEM Logs', icon: FiAlertCircle, action: () => navigate('/siem'), color: 'bg-cyber-warning hover:bg-cyber-warning/80' },
  ]

  const statCards: { label: string; value: string | number; icon: any; color: string; trend: string; modal: ModalType }[] = [
    { label: 'Correlation Alerts', value: alerts?.length || 0, icon: FiAlertTriangle, color: 'text-cyber-danger', trend: `${alertSeverityData.find(d => d.name === 'Critical')?.value || 0} critical`, modal: 'correlation' },
    { label: 'Critical Alerts', value: criticalAlerts.length || stats?.critical_alerts || 0, icon: FiShield, color: 'text-cyber-warning', trend: `${criticalAlerts.filter((a: any) => a.status !== 'resolved').length} unresolved`, modal: 'critical' },
    { label: 'Vulnerabilities', value: vulns?.total ?? stats?.vulnerabilities_found ?? 47, icon: FiActivity, color: 'text-cyber-secondary', trend: 'scan for details', modal: 'vulnerabilities' },
    { label: 'Endpoints', value: wazuhStats ? `${wazuhStats.agents.active ?? 0}/${wazuhStats.agents.total ?? 0}` : '—', icon: FiMonitor, color: 'text-green-400', trend: wazuhStats ? `${wazuhStats.agents.disconnected ?? 0} disconnected` : 'wazuh offline', modal: 'endpoints' },
  ]

  // --- Action handlers ---
  const blockIpMutation = useMutation({
    mutationFn: async (ip: string) => api.post('/api/automation/actions', { action: 'block_ip', data: { ip, reason: 'Dashboard quick action', source: 'dashboard' } }),
    onSuccess: () => { toast.success('IP blocked successfully'); queryClient.invalidateQueries({ queryKey: ['alerts'] }) },
    onError: () => toast.error('Failed to block IP'),
  })

  const resolveAlertMutation = useMutation({
    mutationFn: async (id: number) => api.patch(`/api/correlation/api/v1/alerts/${id}/resolve`),
    onSuccess: () => { toast.success('Alert dismissed'); queryClient.invalidateQueries({ queryKey: ['alerts'] }) },
    onError: () => toast.error('Failed to dismiss alert'),
  })

  const falsePositiveMutation = useMutation({
    mutationFn: async (id: number) => api.post(`/api/vuln/vulnerabilities/${id}/false-positive`),
    onSuccess: () => { toast.success('Marked as false positive'); queryClient.invalidateQueries({ queryKey: ['vulns-dashboard'] }) },
    onError: () => toast.error('Failed to mark false positive'),
  })

  const statCardIcons: Record<ModalType, React.ReactNode> = {
    correlation: <FiAlertTriangle className="text-3xl text-cyber-danger opacity-50" />,
    critical: <FiShield className="text-3xl text-cyber-warning opacity-50" />,
    vulnerabilities: <FiActivity className="text-3xl text-cyber-secondary opacity-50" />,
    endpoints: <FiMonitor className="text-3xl text-green-400 opacity-50" />,
  }

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Dashboard</h1>
        <form onSubmit={handleGlobalSearch} className="flex items-center">
          <div className="relative">
            <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            <input
              type="text"
              placeholder="Search IOC, incident..."
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              className="w-64 pl-10 pr-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 text-sm placeholder-gray-500"
            />
          </div>
        </form>
      </div>

      {/* Quick Actions Row */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm text-gray-400">
          <FiClock className="text-cyber-primary" />
          <span>Last updated: {new Date().toLocaleTimeString()}</span>
        </div>
        <div className="flex items-center gap-3">
          {quickActions.map(({ label, icon: Icon, action, color }) => (
            <button key={label} onClick={action} className={`flex items-center gap-2 px-4 py-2 rounded-lg text-cyber-dark font-medium text-sm transition-colors ${color}`}>
              <Icon className="text-lg" />{label}
            </button>
          ))}
        </div>
      </div>

      {/* Stats Cards — clickable, open modals */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map(({ label, value, color, trend, modal }) => (
          <div
            key={label}
            className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 hover:border-cyber-primary/30 transition-all cursor-pointer hover:shadow-lg hover:shadow-cyber-primary/5 active:scale-[0.98]"
            onClick={() => setActiveModal(modal)}
          >
            <div className="flex items-center justify-between">
              <div>
                <p className="text-gray-400 text-sm">{label}</p>
                <p className={`text-2xl font-bold ${color}`}>{value}</p>
              </div>
              {statCardIcons[modal]}
            </div>
            <p className="text-xs text-gray-500 mt-2">{trend}</p>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Correlation Alerts Over Time</h3>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={alertsByHour}>
              <XAxis dataKey="time" stroke="#666" />
              <YAxis stroke="#666" />
              <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} labelStyle={{ color: '#e0e0e0' }} />
              <Line type="monotone" dataKey="alerts" stroke="#00ff88" strokeWidth={2} dot={{ fill: '#00ff88' }} />
            </LineChart>
          </ResponsiveContainer>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Alert Severity</h3>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie data={alertSeverityData} cx="50%" cy="50%" innerRadius={50} outerRadius={80} dataKey="value" label={({ name, value }) => `${name}: ${value}`}>
                {alertSeverityData.map((entry, index) => <Cell key={`cell-${index}`} fill={entry.color} />)}
              </Pie>
              <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Bottom Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Top Attackers (24h)</h3>
          <div className="space-y-3">
            {topAttackers.length === 0 && <p className="text-gray-500 text-sm text-center py-4">No attacker data yet</p>}
            {topAttackers.map((attacker, idx) => (
              <div key={attacker.ip || idx} className="flex items-center justify-between text-sm">
                <div className="flex items-center gap-3">
                  <span className="text-gray-400 font-mono w-32">{attacker.ip}</span>
                  <span className="px-2 py-0.5 rounded bg-cyber-primary/10 text-cyber-primary text-xs truncate max-w-[160px]" title={attacker.type}>{attacker.type}</span>
                </div>
                <span className="text-cyber-danger font-semibold">{attacker.attacks}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Attack Types (24h)</h3>
          {attackTypes.length === 0 ? (
            <p className="text-gray-500 text-sm text-center py-8">No attack data yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={attackTypes} margin={{ top: 5, right: 10, left: -10, bottom: 5 }}>
                <XAxis dataKey="name" stroke="#666" fontSize={11} angle={-20} textAnchor="end" height={50} interval={0} />
                <YAxis stroke="#666" />
                <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} cursor={{ fill: 'rgba(0,255,136,0.05)' }} />
                <Bar dataKey="count" fill="#00ccff" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Recent Activity */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-lg font-semibold text-gray-200 mb-4">Recent Activity</h3>
        <div className="space-y-3">
          {(activity || []).map((item: any, idx: number) => (
            <div key={idx} className="flex items-center gap-4 text-sm">
              <span className="text-gray-500 w-24">{timeAgo(item.timestamp)}</span>
              <span className={`w-2 h-2 rounded-full ${levelColor(item.level)}`} />
              <span className="text-gray-400 font-mono text-xs w-20">{item.source}</span>
              <span className="text-gray-300 truncate">{item.message}</span>
            </div>
          ))}
          {!activity?.length && <p className="text-center text-gray-500 text-sm py-2">No activity yet</p>}
        </div>
      </div>

      {/* Security News Widget */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-gray-200">Security News</h3>
          <a href="http://192.168.1.33:28000" target="_blank" rel="noreferrer" className="text-xs text-gray-500 hover:text-cyber-primary flex items-center gap-1">
            ThreatWireNews <FiExternalLink className="inline" />
          </a>
        </div>
        <div className="space-y-3">
          {(news || []).map((item: any, idx: number) => (
            <a key={idx} href={item.url} target="_blank" rel="noreferrer" className="flex items-start gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/30 cursor-pointer transition-colors">
              <div className="flex-1">
                <p className="text-gray-200 text-sm">{item.title}</p>
                <div className="flex items-center gap-2 mt-1">
                  <span className="text-xs text-cyber-primary">{item.source}</span>
                  <span className="text-xs text-gray-500">• {item.date}</span>
                </div>
              </div>
              <FiExternalLink className="text-gray-400" />
            </a>
          ))}
          {!news?.length && <p className="text-center text-gray-500 text-sm py-2">No news available</p>}
        </div>
      </div>

      {/* ============ MODALS ============ */}

      {/* Correlation Alerts Modal */}
      <Modal
        isOpen={activeModal === 'correlation'}
        onClose={() => setActiveModal(null)}
        title="Correlation Alerts"
        icon={<FiAlertTriangle />}
        size="xl"
      >
        <div className="space-y-2">
          {(alerts || []).length === 0 && <p className="text-gray-500 text-sm text-center py-8">No alerts yet</p>}
          {(alerts || []).slice(0, 50).map((al: any, idx: number) => (
            <div key={al.id || idx} className="flex items-center gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/20 transition-colors">
              {severityBadge(al.severity)}
              <div className="flex-1 min-w-0">
                <p className="text-gray-200 text-sm font-medium truncate">{al.title || al.rule_name || 'Untitled Alert'}</p>
                <div className="flex items-center gap-3 mt-0.5">
                  {al.source_ip && <span className="text-xs text-gray-400 font-mono">{al.source_ip}</span>}
                  <span className="text-xs text-gray-500">{al.source || 'correlation'}</span>
                </div>
              </div>
              <span className="text-xs text-gray-500 whitespace-nowrap">{timeAgo(al.timestamp || al.created_at)}</span>
              <div className="flex items-center gap-1">
                {al.source_ip && (
                  <button
                    onClick={() => { blockIpMutation.mutate(al.source_ip); toast.loading('Blocking IP...', { id: `block-${al.source_ip}` }) }}
                    className="p-1.5 rounded text-gray-500 hover:text-cyber-danger hover:bg-cyber-danger/10 transition-colors"
                    title="Block IP"
                  >
                    <FiXOctagon className="text-sm" />
                  </button>
                )}
                <button
                  onClick={() => { if (al.id) resolveAlertMutation.mutate(al.id) }}
                  className="p-1.5 rounded text-gray-500 hover:text-cyber-primary hover:bg-cyber-primary/10 transition-colors"
                  title="Dismiss"
                >
                  <FiCheckCircle className="text-sm" />
                </button>
                {al.source_ip && (
                  <button
                    onClick={() => { setActiveModal(null); navigate(`/siem?search=${al.source_ip}`) }}
                    className="p-1.5 rounded text-gray-500 hover:text-cyber-secondary hover:bg-cyber-secondary/10 transition-colors"
                    title="View in SIEM"
                  >
                    <FiEye className="text-sm" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </Modal>

      {/* Critical Alerts Modal */}
      <Modal
        isOpen={activeModal === 'critical'}
        onClose={() => setActiveModal(null)}
        title="Critical Alerts"
        icon={<FiShield />}
        size="xl"
      >
        <div className="space-y-2">
          {criticalAlerts.length === 0 && <p className="text-gray-500 text-sm text-center py-8">No critical alerts</p>}
          {criticalAlerts.slice(0, 50).map((al: any, idx: number) => (
            <div key={al.id || idx} className="flex items-center gap-3 p-3 rounded-lg bg-cyber-dark border border-red-500/20 hover:border-red-500/30 transition-colors">
              {severityBadge(al.severity)}
              <div className="flex-1 min-w-0">
                <p className="text-gray-200 text-sm font-medium truncate">{al.title || al.rule_name || 'Untitled Alert'}</p>
                <div className="flex items-center gap-3 mt-0.5">
                  {al.source_ip && <span className="text-xs text-gray-400 font-mono">{al.source_ip}</span>}
                  <span className="text-xs text-gray-500">{al.source || 'correlation'}</span>
                  {al.status && <span className={`text-xs px-1.5 py-0.5 rounded ${al.status === 'resolved' ? 'bg-green-500/20 text-green-400' : 'bg-yellow-500/20 text-yellow-400'}`}>{al.status}</span>}
                </div>
              </div>
              <span className="text-xs text-gray-500 whitespace-nowrap">{timeAgo(al.timestamp || al.created_at)}</span>
              <div className="flex items-center gap-1">
                {al.source_ip && (
                  <button
                    onClick={() => blockIpMutation.mutate(al.source_ip)}
                    className="p-1.5 rounded text-gray-500 hover:text-cyber-danger hover:bg-cyber-danger/10 transition-colors"
                    title="Block IP"
                  >
                    <FiXOctagon className="text-sm" />
                  </button>
                )}
                <button
                  onClick={() => { if (al.id) resolveAlertMutation.mutate(al.id) }}
                  className="p-1.5 rounded text-gray-500 hover:text-cyber-primary hover:bg-cyber-primary/10 transition-colors"
                  title="Acknowledge"
                >
                  <FiCheckCircle className="text-sm" />
                </button>
                <button
                  onClick={() => {
                    toast.promise(
                      api.post('/api/v1/alerts', { title: `Escalated: ${al.title || al.rule_name}`, message: `Escalated from dashboard. Source IP: ${al.source_ip || 'N/A'}`, severity: al.severity, source: 'dashboard-escalation', source_ip: al.source_ip }),
                      { loading: 'Escalating to Augur...', success: 'Escalated to Augur', error: 'Failed to escalate' }
                    )
                  }}
                  className="p-1.5 rounded text-gray-500 hover:text-cyber-warning hover:bg-cyber-warning/10 transition-colors"
                  title="Escalate to Augur"
                >
                  <FiSend className="text-sm" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </Modal>

      {/* Vulnerabilities Modal */}
      <Modal
        isOpen={activeModal === 'vulnerabilities'}
        onClose={() => setActiveModal(null)}
        title="Vulnerabilities"
        icon={<FiActivity />}
        size="xl"
      >
        {vulnsLoading ? (
          <div className="flex items-center justify-center py-12">
            <FiRefreshCw className="text-cyber-primary animate-spin text-2xl" />
            <span className="ml-3 text-gray-400 text-sm">Scanning for vulnerabilities...</span>
          </div>
        ) : (
          <div className="space-y-2">
            {(!vulns?.data || vulns.data.length === 0) && <p className="text-gray-500 text-sm text-center py-8">No vulnerabilities found</p>}
            {(vulns?.data || []).slice(0, 30).map((v: any, idx: number) => (
              <div key={v.id || idx} className="flex items-center gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/20 transition-colors">
                {severityBadge(v.severity)}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <p className="text-gray-200 text-sm font-medium truncate">{v.name}</p>
                    {v.cve && <span className="text-xs text-cyber-secondary font-mono">{v.cve}</span>}
                  </div>
                  <div className="flex items-center gap-3 mt-0.5">
                    <span className="text-xs text-gray-400 font-mono">{v.host}{v.port ? `:${v.port}` : ''}</span>
                    {v.service && <span className="text-xs text-gray-500">{v.service}</span>}
                    {v.cvss_score != null && (
                      <span className={`text-xs font-bold ${v.cvss_score >= 9 ? 'text-red-400' : v.cvss_score >= 7 ? 'text-orange-400' : 'text-yellow-400'}`}>
                        CVSS {v.cvss_score.toFixed(1)}
                      </span>
                    )}
                  </div>
                </div>
                <span className={`text-xs px-2 py-0.5 rounded ${v.status === 'open' ? 'bg-red-500/20 text-red-400' : v.status === 'fixed' ? 'bg-green-500/20 text-green-400' : 'bg-gray-500/20 text-gray-400'}`}>{v.status}</span>
                <div className="flex items-center gap-1">
                  {v.status === 'open' && (
                    <button
                      onClick={() => falsePositiveMutation.mutate(v.id)}
                      className="p-1.5 rounded text-gray-500 hover:text-cyber-primary hover:bg-cyber-primary/10 transition-colors"
                      title="Mark False Positive"
                    >
                      <FiCheckCircle className="text-sm" />
                    </button>
                  )}
                  <button
                    onClick={() => { setActiveModal(null); navigate(`/vulnerabilities`) }}
                    className="p-1.5 rounded text-gray-500 hover:text-cyber-secondary hover:bg-cyber-secondary/10 transition-colors"
                    title="View Details"
                  >
                    <FiEye className="text-sm" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Modal>

      {/* Endpoints Modal */}
      <Modal
        isOpen={activeModal === 'endpoints'}
        onClose={() => setActiveModal(null)}
        title="Endpoints"
        icon={<FiMonitor />}
        size="lg"
      >
        <div className="space-y-4">
          {/* Wazuh agent fleet */}
          <div className="grid grid-cols-4 gap-3">
            <div className="bg-cyber-dark p-3 rounded-lg text-center">
              <p className="text-2xl font-bold text-green-400">{wazuhStats?.agents?.active ?? '—'}</p>
              <p className="text-xs text-gray-400">Active</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded-lg text-center">
              <p className="text-2xl font-bold text-cyber-warning">{wazuhStats?.agents?.disconnected ?? '—'}</p>
              <p className="text-xs text-gray-400">Disconnected</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded-lg text-center">
              <p className="text-2xl font-bold text-cyber-secondary">{wazuhStats?.agents?.total ?? '—'}</p>
              <p className="text-xs text-gray-400">Total</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded-lg text-center">
              <p className="text-2xl font-bold text-cyber-danger">{wazuhStats?.alerts_24h?.critical_24h ?? '—'}</p>
              <p className="text-xs text-gray-400">Critical 24h</p>
            </div>
          </div>

          {/* Wazuh detections (level >= 7, last 24h) */}
          <div>
            <h3 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-2">
              <FiAlertCircle className="text-cyber-danger" />
              Wazuh Detections {wazuhStats?.alerts_24h?.total_24h != null ? `(${wazuhStats.alerts_24h.total_24h.toLocaleString()} / 24h)` : '(—)'}
            </h3>
            <div className="space-y-2">
              {(wazuhRecent ?? []).length === 0 && (
                <p className="text-gray-500 text-xs">{wazuhRecent === null ? 'Wazuh adapter offline' : 'No detections above level 7 in the last 24h'}</p>
              )}
              {(wazuhRecent ?? []).slice(0, 6).map((d: any) => (
                <div key={d.id} className="flex items-center justify-between p-2 bg-cyber-dark rounded text-sm">
                  <div className="flex items-center gap-2">
                    <span className={`w-2 h-2 rounded-full ${(d.level ?? 0) >= 13 ? 'bg-cyber-danger' : (d.level ?? 0) >= 10 ? 'bg-cyber-warning' : 'bg-yellow-500'}`} />
                    <span className="text-gray-200">{d.agent_name}</span>
                  </div>
                  <span className="text-gray-400 font-mono text-xs truncate max-w-[40%]" title={d.rule_description}>{d.rule_description}</span>
                  <span className="text-gray-500 text-xs">lvl {d.level}</span>
                </div>
              ))}
            </div>
          </div>

          {wazuhStats?.dashboard_url && (
            <a
              href={wazuhStats.dashboard_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-2 px-4 py-2 bg-cyber-primary/10 border border-cyber-primary/30 text-cyber-primary rounded text-sm font-medium hover:bg-cyber-primary/20 transition-colors"
            >
              <FiExternalLink /> Open Wazuh Dashboard
            </a>
          )}

          {/* Quick Actions */}
          <div className="flex gap-2 pt-2">
            <button className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded text-gray-300 text-sm hover:border-cyber-primary transition-colors">
              <FiDownload /> Scan All
            </button>
            <button className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded text-gray-300 text-sm hover:border-cyber-primary transition-colors">
              <FiLock /> Isolate
            </button>
            <button
              onClick={() => { setActiveModal(null); navigate('/system-status') }}
              className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-primary text-cyber-dark rounded text-sm font-medium"
            >
              <FiGlobe /> View All
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
