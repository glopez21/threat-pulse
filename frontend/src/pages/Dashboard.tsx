import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar, PieChart, Pie, Cell } from 'recharts'
import { FiAlertTriangle, FiShield, FiActivity, FiClock, FiPlus, FiPlay, FiAlertCircle, FiExternalLink, FiMonitor, FiLock, FiDownload, FiGlobe, FiSearch } from 'react-icons/fi'
import { useNavigate } from 'react-router-dom'
import api from '../lib/api'
import { DashboardStats } from '../types/api'

const severityColors = {
  low: '#00ff88',
  medium: '#ffaa00',
  high: '#ff6b35',
  critical: '#ff3366',
}

const topAttackers = [
  { ip: '192.168.1.100', attacks: 145, type: 'Port Scan' },
  { ip: '10.0.0.50', attacks: 98, type: 'Brute Force' },
  { ip: '172.16.0.25', attacks: 76, type: 'SQL Injection' },
  { ip: '192.168.50.1', attacks: 54, type: 'XSS' },
  { ip: '10.10.10.10', attacks: 32, type: 'DDoS' },
]

export default function Dashboard() {
  const navigate = useNavigate()
  const [edrPanelOpen, setEdrPanelOpen] = useState(false)
  const [globalSearch, setGlobalSearch] = useState('')
  
  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault()
    if (globalSearch.trim()) {
      navigate(`/threatintel?search=${encodeURIComponent(globalSearch.trim())}`)
    }
  }
  
  const { data: edrStats } = useQuery({
    queryKey: ['edr-stats'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/orchestrator/edr/stats')
        return res.data
      } catch {
        return {
          total_endpoints: 152,
          healthy_endpoints: 148,
          isolated_endpoints: 2,
          compromised_endpoints: 2,
          quarantined_files: 5,
          active_threats: 3,
          last_scan: new Date().toISOString(),
        }
      }
    },
    refetchInterval: 30000,
  })
  
  const { data: stats } = useQuery<DashboardStats>({
    queryKey: ['dashboard-stats'],
    queryFn: async () => {
      const res = await api.get('/api/orchestrator/stats')
      return res.data
    },
    refetchInterval: 30000,
  })

  const { data: activity } = useQuery<any[]>({
    queryKey: ['recent-activity'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/siem/api/v1/logs?limit=10')
        return res.data
      } catch {
        return []
      }
    },
    refetchInterval: 30000,
  })

  const { data: news } = useQuery<any[]>({
    queryKey: ['security-news'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/twn/api/articles?limit=5')
        return res.data
      } catch {
        return []
      }
    },
    refetchInterval: 600000,
  })

  const { data: incidents } = useQuery<any[]>({
    queryKey: ['incidents'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/incidents')
        return res.data
      } catch {
        return []
      }
    },
    refetchInterval: 30000,
  })

  const { data: incidentStats } = useQuery<any>({
    queryKey: ['incident-stats'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/incidents/stats')
        return res.data
      } catch {
        return { by_severity: {} }
      }
    },
    refetchInterval: 30000,
  })

  const incidentData = useMemo(() => {
    const buckets: { time: string; incidents: number }[] = []
    const now = Date.now()
    const today = new Date()
    today.setHours(0, 0, 0, 0)
    for (let h = 0; h < 24; h++) {
      buckets.push({ time: `${String(h).padStart(2, '0')}:00`, incidents: 0 })
    }
    ;(incidents || []).forEach((inc) => {
      const t = new Date(inc.created_at)
      if (t.getTime() >= today.getTime() && t.getTime() <= now) {
        buckets[t.getHours()].incidents += 1
      }
    })
    return buckets
  }, [incidents])

  const severityData = useMemo(() => {
    const by = incidentStats?.by_severity || {}
    return [
      { name: 'Critical', value: by.critical || 0, color: severityColors.critical },
      { name: 'High', value: by.high || 0, color: severityColors.high },
      { name: 'Medium', value: by.medium || 0, color: severityColors.medium },
      { name: 'Low', value: by.low || 0, color: severityColors.low },
    ]
  }, [incidentStats])

  const timeAgo = (iso: string) => {
    const diff = Math.max(0, Date.now() - new Date(iso).getTime())
    const mins = Math.floor(diff / 60000)
    if (mins < 1) return 'just now'
    if (mins < 60) return `${mins} min ago`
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

  const quickActions = [
    { label: 'Create Incident', icon: FiPlus, action: () => navigate('/incidents'), color: 'bg-cyber-primary hover:bg-cyber-primary/80' },
    { label: 'Run Scan', icon: FiPlay, action: () => navigate('/vulnerabilities'), color: 'bg-cyber-secondary hover:bg-cyber-secondary/80' },
    { label: 'View Alerts', icon: FiAlertCircle, action: () => navigate('/siem'), color: 'bg-cyber-warning hover:bg-cyber-warning/80' },
  ]

  const statCards = [
    { label: 'Open Incidents', value: stats?.open_incidents || 12, icon: FiAlertTriangle, color: 'text-cyber-danger', trend: '+3 today', link: '/incidents' },
    { label: 'Critical Alerts', value: stats?.critical_alerts || 5, icon: FiShield, color: 'text-cyber-warning', trend: '2 unassigned', link: '/siem' },
    { label: 'Vulnerabilities', value: stats?.vulnerabilities_found || 47, icon: FiActivity, color: 'text-cyber-secondary', trend: '12 critical', link: '/vulnerabilities' },
    { label: 'Endpoints', value: `${edrStats?.healthy_endpoints || 148}/${edrStats?.total_endpoints || 152}`, icon: FiMonitor, color: 'text-green-400', trend: `${edrStats?.isolated_endpoints || 2} isolated` },
  ]

  const handleCardClick = (link: string | undefined) => {
    if (link) navigate(link)
  }

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Dashboard</h1>
        
        {/* Global Search */}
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
            <button
              key={label}
              onClick={action}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg text-cyber-dark font-medium text-sm transition-colors ${color}`}
            >
              <Icon className="text-lg" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map(({ label, value, icon: Icon, color, trend, link }) => (
          <div 
            key={label} 
            className={`bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 hover:border-cyber-primary/30 transition-colors ${link ? 'cursor-pointer' : ''}`}
            onClick={() => handleCardClick(link)}
          >
            <div className="flex items-center justify-between">
              <div>
                <p className="text-gray-400 text-sm">{label}</p>
                <p className={`text-2xl font-bold ${color}`}>{value}</p>
              </div>
              <Icon className={`text-3xl ${color} opacity-50`} />
            </div>
            <p className="text-xs text-gray-500 mt-2">{trend}</p>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Incidents Over Time */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Incidents Over Time</h3>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={incidentData}>
              <XAxis dataKey="time" stroke="#666" />
              <YAxis stroke="#666" />
              <Tooltip 
                contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }}
                labelStyle={{ color: '#e0e0e0' }}
              />
              <Line type="monotone" dataKey="incidents" stroke="#00ff88" strokeWidth={2} dot={{ fill: '#00ff88' }} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Incident Severity</h3>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={severityData}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={80}
                dataKey="value"
                label={({ name, value }) => `${name}: ${value}`}
              >
                {severityData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Bottom Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Attackers */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Top Attackers (24h)</h3>
          <div className="space-y-3">
            {topAttackers.map((attacker, idx) => (
              <div key={idx} className="flex items-center justify-between text-sm">
                <div className="flex items-center gap-3">
                  <span className="text-gray-400 font-mono w-32">{attacker.ip}</span>
                  <span className="px-2 py-0.5 rounded bg-cyber-primary/10 text-cyber-primary text-xs">
                    {attacker.type}
                  </span>
                </div>
                <span className="text-cyber-danger font-semibold">{attacker.attacks}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Attack Types */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4">Attack Types (24h)</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart
              data={[
                { name: 'Port Scan', count: 145 },
                { name: 'Brute Force', count: 98 },
                { name: 'SQLi', count: 76 },
                { name: 'XSS', count: 54 },
                { name: 'DDoS', count: 32 },
              ]}
            >
              <XAxis dataKey="name" stroke="#666" fontSize={12} />
              <YAxis stroke="#666" />
              <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
              <Bar dataKey="count" fill="#00ccff" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Activity */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-lg font-semibold text-gray-200 mb-4">Recent Activity</h3>
        <div className="space-y-3">
          {(activity || []).map((item, idx) => (
            <div key={idx} className="flex items-center gap-4 text-sm">
              <span className="text-gray-500 w-24">{timeAgo(item.timestamp)}</span>
              <span className={`w-2 h-2 rounded-full ${levelColor(item.level)}`} />
              <span className="text-gray-400 font-mono text-xs w-20">{item.source}</span>
              <span className="text-gray-300 truncate">{item.message}</span>
            </div>
          ))}
          {!activity?.length && (
            <p className="text-center text-gray-500 text-sm py-2">No activity yet</p>
          )}
        </div>
      </div>

      {/* Cybersecurity News Widget */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-gray-200">Security News</h3>
          <a href="http://192.168.1.33:28000" target="_blank" rel="noreferrer" className="text-xs text-gray-500 hover:text-cyber-primary flex items-center gap-1">
            ThreatWireNews <FiExternalLink className="inline" />
          </a>
        </div>
        <div className="space-y-3">
          {(news || []).map((item, idx) => (
            <a
              key={idx}
              href={item.url}
              target="_blank"
              rel="noreferrer"
              className="flex items-start gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/30 cursor-pointer transition-colors"
            >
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
          {!news?.length && (
            <p className="text-center text-gray-500 text-sm py-2">
              No news available
            </p>
          )}
        </div>
      </div>

      {/* EDR Side Panel */}
      {edrPanelOpen && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setEdrPanelOpen(false)}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/20 w-full max-w-2xl max-h-[80vh] overflow-y-auto" onClick={e => e.stopPropagation()}>
            <div className="p-4 border-b border-cyber-primary/20 flex items-center justify-between">
              <h2 className="text-xl font-bold text-gray-100 flex items-center gap-2">
                <FiMonitor className="text-green-400" />
                Endpoint Security
              </h2>
              <button onClick={() => setEdrPanelOpen(false)} className="text-gray-400 hover:text-gray-200">✕</button>
            </div>
            
            <div className="p-4 space-y-4">
              {/* Stats Row */}
              <div className="grid grid-cols-4 gap-3">
                <div className="bg-cyber-dark p-3 rounded-lg text-center">
                  <p className="text-2xl font-bold text-green-400">{edrStats?.healthy_endpoints || 148}</p>
                  <p className="text-xs text-gray-400">Healthy</p>
                </div>
                <div className="bg-cyber-dark p-3 rounded-lg text-center">
                  <p className="text-2xl font-bold text-cyber-warning">{edrStats?.isolated_endpoints || 2}</p>
                  <p className="text-xs text-gray-400">Isolated</p>
                </div>
                <div className="bg-cyber-dark p-3 rounded-lg text-center">
                  <p className="text-2xl font-bold text-cyber-danger">{edrStats?.compromised_endpoints || 2}</p>
                  <p className="text-xs text-gray-400">Compromised</p>
                </div>
                <div className="bg-cyber-dark p-3 rounded-lg text-center">
                  <p className="text-2xl font-bold text-cyber-secondary">{edrStats?.quarantined_files || 5}</p>
                  <p className="text-xs text-gray-400">Quarantined</p>
                </div>
              </div>

              {/* Active Threats */}
              <div>
                <h3 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-2">
                  <FiAlertCircle className="text-cyber-danger" />
                  Active Threats ({edrStats?.active_threats || 3})
                </h3>
                <div className="space-y-2">
                  {[
                    { host: 'WORKSTATION-01', threat: 'Trojan.GenericKD.45678', severity: 'high', time: '10 min ago' },
                    { host: 'SERVER-03', threat: ' ransomwareansom.a', severity: 'critical', time: '25 min ago' },
                    { host: 'LAPTOP-15', threat: 'Adware.PUP.1234', severity: 'medium', time: '1 hour ago' },
                  ].map((threat, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2 bg-cyber-dark rounded text-sm">
                      <div className="flex items-center gap-2">
                        <span className={`w-2 h-2 rounded-full ${
                          threat.severity === 'critical' ? 'bg-cyber-danger' :
                          threat.severity === 'high' ? 'bg-cyber-warning' : 'bg-yellow-500'
                        }`} />
                        <span className="text-gray-200">{threat.host}</span>
                      </div>
                      <span className="text-gray-400 font-mono text-xs">{threat.threat}</span>
                      <span className="text-gray-500 text-xs">{threat.time}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Quick Actions */}
              <div className="flex gap-2 pt-2">
                <button className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded text-gray-300 text-sm hover:border-cyber-primary">
                  <FiDownload /> Scan All
                </button>
                <button className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded text-gray-300 text-sm hover:border-cyber-primary">
                  <FiLock /> Isolate
                </button>
                <button className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-cyber-primary text-cyber-dark rounded text-sm font-medium">
                  <FiGlobe /> View All
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}