import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiGlobe as FiNetwork, FiRefreshCw, FiSearch, FiAlertTriangle, FiLock, FiWifi, FiLink, FiTarget, FiArrowUp, FiArrowDown } from 'react-icons/fi'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts'
import api from '../lib/api'

type ScannerTab = 'overview' | 'port' | 'vuln' | 'threat' | 'wifi' | 'siem'

interface PortScanResult {
  host: string
  scan_time: string
  total_ports_scanned: number
  open_ports: number
  results: { port: number; is_open: boolean; service: string; banner?: string }[]
}

interface VulnScanResult {
  host: string
  scan_time: string
  total_vulns: number
  critical: number
  high: number
  medium: number
  low: number
  results: { vuln_id: string; name: string; severity: string; description: string; host: string; port: number; details?: string }[]
}

interface ThreatAlert {
  threat_id: string
  name: string
  severity: string
  source_ip: string
  details: string
  timestamp: string
  count?: number
}

interface DetectionAlert {
  id: number
  alert_type: string
  severity: string
  source_ip: string | null
  destination_ip: string | null
  description: string | null
  status: string
  created_at: string
}

interface WiFiNetworkResult {
  ssid: string
  bssid: string
  channel: number
  signal: number
  security: string
  vendor: string
  status: string
  last_seen: string
}

interface WiFiScanResult {
  scan_time: string
  total_networks: number
  trusted: number
  rogue: number
  networks: WiFiNetworkResult[]
}

interface CorrelationResult {
  source: string
  match_type: string
  details: string
  severity: string
  timestamp: string
}

interface CorrelationResponse {
  indicator: string
  indicator_type: string
  total_matches: number
  results: CorrelationResult[]
}

interface DashboardSummary {
  total_flows_24h: number
  total_alerts_24h: number
  critical_alerts: number
  port_scans_detected: number
  top_attack_sources: { ip: string; count: number }[]
  protocol_distribution: Record<string, number>
}

interface TrafficStats {
  total_flows: number
  total_bytes: number
  total_packets: number
  top_talkers: { ip: string; in: number; out: number; flows: number }[]
  top_protocols: Record<string, number>
  time_range: { start: string; end: string }
}

interface SIEMEvent {
  source: string
  event_type: string
  details: string
  severity: string
  timestamp?: string
}

const NET_API = '/api/network/api/v1'

export default function NetworkMonitor() {
  const [activeTab, setActiveTab] = useState<ScannerTab>('overview')
  const [scanHost, setScanHost] = useState('')
  const [scanLoading, setScanLoading] = useState(false)
  const [scanError, setScanError] = useState<string | null>(null)
  const [portResults, setPortResults] = useState<PortScanResult | null>(null)
  const [vulnResults, setVulnResults] = useState<VulnScanResult | null>(null)
  const [threatResults, setThreatResults] = useState<ThreatAlert[]>([])
  const [threatInput, setThreatInput] = useState('')
  const [threatType, setThreatType] = useState<'log' | 'flow'>('log')
  const [wifiResults, setWifiResults] = useState<WiFiScanResult | null>(null)
  const [siemResults, setSiemResults] = useState<CorrelationResponse | null>(null)
  const [siemIndicator, setSiemIndicator] = useState('')

  const { data: dashboard, refetch: refetchDash } = useQuery<DashboardSummary>({
    queryKey: ['network-dashboard'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/dashboard/summary`)
        return res.data
      } catch { return null as unknown as DashboardSummary }
    },
    refetchInterval: 15000,
  })

  const { data: trafficStats, refetch: refetchStats } = useQuery<TrafficStats>({
    queryKey: ['network-stats'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/traffic/stats?hours=24`)
        return res.data
      } catch { return null as unknown as TrafficStats }
    },
    refetchInterval: 15000,
  })

  const { data: flows, isLoading, refetch: refetchFlows } = useQuery<{ data: Record<string, unknown>[]; total: number }>({
    queryKey: ['network-flows'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/traffic/flows?limit=20`)
        return res.data
      } catch { return { data: [], total: 0 } }
    },
    refetchInterval: 10000,
  })

  const { data: detectAlerts } = useQuery<DetectionAlert[]>({
    queryKey: ['detection-alerts'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/detection/alerts?limit=20`)
        return res.data
      } catch { return [] }
    },
    refetchInterval: 15000,
  })

  const { data: siemEvents } = useQuery<{ events: SIEMEvent[]; total: number }>({
    queryKey: ['siem-events'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/siem/events?limit=20`)
        return res.data
      } catch { return { events: [], total: 0 } }
    },
    refetchInterval: 30000,
  })

  const { data: detectThreatAlerts } = useQuery<ThreatAlert[]>({
    queryKey: ['threat-alerts'],
    queryFn: async () => {
      try {
        const res = await api.get(`${NET_API}/detect/alerts`)
        return res.data
      } catch { return [] }
    },
    refetchInterval: 30000,
  })

  const allAlerts = [...(detectThreatAlerts || []), ...(detectAlerts || []).map(a => ({
    threat_id: `det-${a.id}`,
    name: a.alert_type,
    severity: a.severity,
    source_ip: a.source_ip || 'unknown',
    details: a.description || '',
    timestamp: a.created_at,
  }))].slice(0, 20)

  const handleRefreshAll = () => {
    refetchDash()
    refetchStats()
    refetchFlows()
  }

  const handlePortScan = async () => {
    if (!scanHost.trim()) return
    setScanLoading(true); setScanError(null); setPortResults(null)
    try {
      const res = await api.post(`${NET_API}/scanner/scan`, { host: scanHost, quick: true })
      setPortResults(res.data)
    } catch (err) { setScanError((err as { response?: { data?: { detail?: string } } }).response?.data?.detail || 'Port scan failed') }
    finally { setScanLoading(false) }
  }

  const handleVulnScan = async () => {
    if (!scanHost.trim()) return
    setScanLoading(true); setScanError(null); setVulnResults(null)
    try {
      const res = await api.post(`${NET_API}/vuln/scan`, { host: scanHost, port: 443 })
      setVulnResults(res.data)
    } catch (err) { setScanError((err as { response?: { data?: { detail?: string } } }).response?.data?.detail || 'Vulnerability scan failed') }
    finally { setScanLoading(false) }
  }

  const handleThreatAnalyze = async () => {
    if (!threatInput.trim()) return
    setScanLoading(true); setScanError(null)
    try {
      const res = await api.post(
        `${NET_API}/detect/analyze/${threatType === 'log' ? 'log' : 'flow'}`,
        threatType === 'log'
          ? { log_line: threatInput, source_ip: 'unknown' }
          : { source_ip: threatInput, destination_ip: '0.0.0.0', destination_port: 0, bytes_out: 0, bytes_in: 0 }
      )
      if (res.data?.detected && res.data?.threat) {
        setThreatResults(prev => [res.data.threat, ...prev].slice(0, 50))
      } else if (!res.data?.detected) {
        setScanError('No threats detected in the provided input')
      }
    } catch (err) { setScanError((err as { response?: { data?: { detail?: string } } }).response?.data?.detail || 'Threat analysis failed') }
    finally { setScanLoading(false) }
  }

  const handleWifiScan = async () => {
    setScanLoading(true); setScanError(null); setWifiResults(null)
    try {
      const res = await api.post(`${NET_API}/wifi/scan`)
      setWifiResults(res.data)
    } catch (err) { setScanError((err as { response?: { data?: { detail?: string } } }).response?.data?.detail || 'WiFi scan failed') }
    finally { setScanLoading(false) }
  }

  const handleSiemCorrelate = async () => {
    if (!siemIndicator.trim()) return
    setScanLoading(true); setScanError(null); setSiemResults(null)
    try {
      const res = await api.post(`${NET_API}/siem/correlate`, { indicator: siemIndicator, indicator_type: 'ip' })
      setSiemResults(res.data)
    } catch (err) { setScanError((err as { response?: { data?: { detail?: string } } }).response?.data?.detail || 'SIEM correlation failed') }
    finally { setScanLoading(false) }
  }

  const protocolData = trafficStats?.top_protocols
    ? Object.entries(trafficStats.top_protocols).map(([name, value]) => ({ name, value }))
    : []

  const topTalkers = trafficStats?.top_talkers || []

  const tabs = [
    { id: 'overview' as ScannerTab, label: 'Overview', icon: FiActivity },
    { id: 'port' as ScannerTab, label: 'Port Scan', icon: FiTarget },
    { id: 'vuln' as ScannerTab, label: 'Vuln Scan', icon: FiLock },
    { id: 'threat' as ScannerTab, label: 'Threats', icon: FiAlertTriangle },
    { id: 'wifi' as ScannerTab, label: 'WiFi', icon: FiWifi },
    { id: 'siem' as ScannerTab, label: 'SIEM', icon: FiLink },
  ]

  const severityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'text-red-400 bg-red-500/20'
      case 'high': return 'text-orange-400 bg-orange-500/20'
      case 'medium': return 'text-yellow-400 bg-yellow-500/20'
      case 'low': return 'text-blue-400 bg-blue-500/20'
      default: return 'text-gray-400 bg-gray-500/20'
    }
  }

  const formatBytes = (b: number) => {
    if (b >= 1073741824) return `${(b / 1073741824).toFixed(1)} GB`
    if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB`
    if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`
    return `${b} B`
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Network Monitor</h1>
        <button onClick={handleRefreshAll} className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary transition-colors">
          <FiRefreshCw className="text-sm" />
          <span>Refresh</span>
        </button>
      </div>

      <div className="flex gap-2 border-b border-cyber-primary/20 pb-2 overflow-x-auto">
        {tabs.map((tab) => (
          <button key={tab.id} onClick={() => { setActiveTab(tab.id); setScanError(null) }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm whitespace-nowrap transition-colors ${activeTab === tab.id ? 'bg-cyber-primary text-cyber-dark' : 'text-gray-400 hover:text-gray-200 hover:bg-cyber-dark'}`}>
            <tab.icon className="text-lg" />
            {tab.label}
            {tab.id === 'threat' && allAlerts.length > 0 && (
              <span className="ml-1 px-1.5 py-0.5 text-xs bg-red-500 text-white rounded-full">{allAlerts.length}</span>
            )}
          </button>
        ))}
      </div>

      {scanError && (
        <div className="bg-red-900/30 border border-red-500/30 rounded-lg p-3 flex items-center gap-2">
          <FiAlertTriangle className="text-red-400" />
          <span className="text-red-300 text-sm">{scanError}</span>
          <button onClick={() => setScanError(null)} className="ml-auto text-red-400 hover:text-red-300">&times;</button>
        </div>
      )}

      {activeTab === 'overview' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiActivity className="text-2xl text-cyber-primary" />
                <div>
                  <p className="text-gray-400 text-sm">Flows (24h)</p>
                  <p className="text-xl font-bold text-gray-200">{dashboard?.total_flows_24h ?? '—'}</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiNetwork className="text-2xl text-cyber-secondary" />
                <div>
                  <p className="text-gray-400 text-sm">Total Traffic</p>
                  <p className="text-xl font-bold text-gray-200">{trafficStats ? formatBytes(trafficStats.total_bytes) : '—'}</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiAlertTriangle className="text-2xl text-red-400" />
                <div>
                  <p className="text-gray-400 text-sm">Alerts</p>
                  <p className="text-xl font-bold text-gray-200">{dashboard?.total_alerts_24h ?? 0}</p>
                  {dashboard?.critical_alerts ? <p className="text-xs text-red-400">{dashboard.critical_alerts} critical</p> : null}
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiTarget className="text-2xl text-orange-400" />
                <div>
                  <p className="text-gray-400 text-sm">Port Scans</p>
                  <p className="text-xl font-bold text-gray-200">{dashboard?.port_scans_detected ?? 0}</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 cursor-pointer hover:border-cyber-primary/30 transition-colors" onClick={() => setActiveTab('wifi')}>
              <div className="flex items-center gap-3">
                <FiWifi className="text-2xl text-purple-400" />
                <div>
                  <p className="text-gray-400 text-sm">WiFi</p>
                  <p className="text-sm text-cyber-primary">Scan Networks</p>
                </div>
              </div>
            </div>
          </div>

          {dashboard?.top_attack_sources && dashboard.top_attack_sources.length > 0 && (
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <h3 className="text-sm font-semibold text-gray-300 mb-3">Top Attack Sources</h3>
              <div className="space-y-2">
                {dashboard.top_attack_sources.slice(0, 5).map((s, i) => (
                  <div key={i} className="flex items-center justify-between bg-cyber-dark rounded p-2">
                    <span className="text-gray-300 font-mono text-sm">{s.ip}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-red-400 font-bold">{s.count}</span>
                      <span className="text-gray-500 text-xs">events</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {protocolData.length > 0 && (
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <h3 className="text-sm font-semibold text-gray-300 mb-3">Protocol Distribution</h3>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {protocolData.map((p) => (
                  <div key={p.name} className="bg-cyber-dark rounded p-3 text-center">
                    <p className="text-gray-400 text-xs">{p.name.toUpperCase()}</p>
                    <p className="text-cyber-primary font-bold">{p.value}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'port' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2"><FiTarget className="text-cyber-primary" /> Port Scanner</h3>
          <div className="flex gap-3 mb-4">
            <input type="text" placeholder="Enter hostname or IP (e.g. 192.168.1.1, scanme.nmap.org)" value={scanHost} onChange={(e) => setScanHost(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handlePortScan()} className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 placeholder-gray-600" />
            <button onClick={handlePortScan} disabled={scanLoading || !scanHost.trim()} className="px-6 py-2 bg-cyber-primary text-cyber-dark rounded-lg font-medium disabled:opacity-50 hover:opacity-90">{scanLoading ? 'Scanning...' : 'Scan Ports'}</button>
          </div>
          {portResults && (
            <div className="mt-4">
              <p className="text-gray-400 mb-2"><span className="text-cyber-primary font-semibold">{portResults.host}</span> — Found <span className="text-green-400 font-semibold">{portResults.open_ports}</span> open ports out of {portResults.total_ports_scanned} scanned <span className="text-gray-500 ml-2">({portResults.scan_time})</span></p>
              {portResults.results.length > 0 ? (
                <div className="bg-cyber-dark rounded-lg p-4 overflow-x-auto">
                  <table className="w-full"><thead><tr className="text-left text-gray-400 text-sm"><th className="pb-2">Port</th><th className="pb-2">Status</th><th className="pb-2">Service</th>{portResults.results.some(r => r.banner) && <th className="pb-2">Banner</th>}</tr></thead>
                  <tbody>{portResults.results.map((r, i) => (
                    <tr key={i} className="border-t border-cyber-primary/10"><td className="py-2 text-cyber-primary font-mono">{r.port}</td><td className="py-2 text-green-400">Open</td><td className="py-2 text-gray-300">{r.service}</td>{portResults.results.some(r => r.banner) && <td className="py-2 text-gray-500 text-xs">{r.banner || '—'}</td>}</tr>
                  ))}</tbody></table>
                </div>
              ) : <p className="text-yellow-400">No open ports found on {portResults.host}</p>}
            </div>
          )}
        </div>
      )}

      {activeTab === 'vuln' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2"><FiLock className="text-cyber-secondary" /> Vulnerability Scanner</h3>
          <div className="flex gap-3 mb-4">
            <input type="text" placeholder="Enter hostname or IP (e.g. example.com)" value={scanHost} onChange={(e) => setScanHost(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleVulnScan()} className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 placeholder-gray-600" />
            <button onClick={handleVulnScan} disabled={scanLoading || !scanHost.trim()} className="px-6 py-2 bg-cyber-secondary text-cyber-dark rounded-lg font-medium disabled:opacity-50 hover:opacity-90">{scanLoading ? 'Scanning...' : 'Scan Vulns'}</button>
          </div>
          {vulnResults && (
            <div className="mt-4">
              <div className="flex gap-4 mb-4">
                <div className="bg-cyber-dark p-3 rounded"><p className="text-red-400 font-bold text-xl">{vulnResults.critical + vulnResults.high}</p><p className="text-gray-400 text-sm">Critical/High</p></div>
                <div className="bg-cyber-dark p-3 rounded"><p className="text-yellow-400 font-bold text-xl">{vulnResults.medium}</p><p className="text-gray-400 text-sm">Medium</p></div>
                <div className="bg-cyber-dark p-3 rounded"><p className="text-gray-400 font-bold text-xl">{vulnResults.low}</p><p className="text-gray-400 text-sm">Low</p></div>
                <div className="bg-cyber-dark p-3 rounded"><p className="text-gray-300 font-bold text-xl">{vulnResults.scan_time}</p><p className="text-gray-400 text-sm">Scan Time</p></div>
              </div>
              {vulnResults.results.length > 0 ? (
                <div className="space-y-2">{vulnResults.results.map((v, i) => (
                  <div key={i} className={`p-3 rounded border ${v.severity === 'critical' || v.severity === 'high' ? 'border-red-500/30 bg-red-500/10' : v.severity === 'medium' ? 'border-yellow-500/30 bg-yellow-500/10' : 'border-cyber-primary/10'}`}>
                    <div className="flex justify-between"><span className="text-gray-200 font-medium">{v.name}</span><span className={`px-2 py-0.5 rounded text-xs ${v.severity === 'critical' ? 'bg-red-500 text-white' : v.severity === 'high' ? 'bg-orange-500 text-white' : v.severity === 'medium' ? 'bg-yellow-500 text-black' : 'bg-gray-500 text-white'}`}>{v.severity}</span></div>
                    <p className="text-gray-400 text-sm mt-1">{v.description}</p>
                    {v.details && <p className="text-gray-500 text-xs mt-1">{v.details}</p>}
                  </div>
                ))}</div>
              ) : <p className="text-green-400">No vulnerabilities found on {vulnResults.host}</p>}
            </div>
          )}
        </div>
      )}

      {activeTab === 'threat' && (
        <div className="space-y-4">
          <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
            <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2"><FiAlertTriangle className="text-yellow-400" /> Threat Detection</h3>
            <div className="flex gap-3 mb-4">
              <select value={threatType} onChange={(e) => setThreatType(e.target.value as 'log' | 'flow')} className="px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200">
                <option value="log">Log Analysis</option>
                <option value="flow">Flow Analysis</option>
              </select>
              {threatType === 'log' ? (
                <input type="text" placeholder="Enter log line to analyze" value={threatInput} onChange={(e) => setThreatInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleThreatAnalyze()} className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 placeholder-gray-600" />
              ) : (
                <input type="text" placeholder="Enter source IP address" value={threatInput} onChange={(e) => setThreatInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleThreatAnalyze()} className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 placeholder-gray-600" />
              )}
              <button onClick={handleThreatAnalyze} disabled={scanLoading || !threatInput.trim()} className="px-6 py-2 bg-yellow-500 text-black rounded-lg font-medium disabled:opacity-50 hover:opacity-90">{scanLoading ? 'Analyzing...' : 'Analyze'}</button>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
              {Object.entries({ 'SQL Injection': 'sql_injection', 'XSS Attempt': 'xss_attempt', 'Brute Force': 'brute_force', 'Port Scan': 'port_scan' }).map(([label, key]) => (
                <div key={key} className="bg-cyber-dark p-3 rounded text-center cursor-pointer hover:bg-cyber-primary/10 transition-colors" onClick={() => { setThreatType('log'); setThreatInput(label.toLowerCase()) }}>
                  <FiSearch className="text-xl text-cyber-primary mx-auto mb-1" />
                  <p className="text-gray-400 text-xs">{label}</p>
                </div>
              ))}
            </div>
          </div>

          {threatResults.length > 0 && (
            <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
              <h4 className="text-md font-semibold text-gray-200 mb-3">Detected Threats</h4>
              <div className="space-y-2">{threatResults.map((t, i) => (
                <div key={i} className={`p-3 rounded border ${t.severity === 'critical' ? 'border-red-500/30 bg-red-500/10' : t.severity === 'high' ? 'border-orange-500/30 bg-orange-500/10' : 'border-yellow-500/30 bg-yellow-500/10'}`}>
                  <div className="flex justify-between"><span className="text-gray-200 font-medium">{t.name}</span><span className={`px-2 py-0.5 rounded text-xs ${severityColor(t.severity)}`}>{t.severity}</span></div>
                  <p className="text-gray-400 text-sm mt-1">{t.details}</p>
                  {t.source_ip && <p className="text-gray-500 text-xs mt-1">Source: {t.source_ip}</p>}
                </div>
              ))}</div>
            </div>
          )}

          {allAlerts.length > 0 && (
            <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
              <h4 className="text-md font-semibold text-gray-200 mb-3">Recent Alerts</h4>
              <div className="space-y-2">{allAlerts.slice(0, 10).map((a, i) => (
                <div key={i} className="bg-cyber-dark p-3 rounded flex justify-between items-center">
                  <div><p className="text-gray-200">{a.name}</p><p className="text-gray-500 text-xs">{a.source_ip} — {a.details?.slice(0, 80)}</p></div>
                  <span className={`px-2 py-1 rounded text-xs ${severityColor(a.severity)}`}>{a.severity}</span>
                </div>
              ))}</div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'wifi' && (
        <div className="space-y-4">
          <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold text-gray-200 flex items-center gap-2"><FiWifi className="text-purple-400" /> WiFi / Rogue AP Detection</h3>
              <button onClick={handleWifiScan} disabled={scanLoading} className="flex items-center gap-2 px-4 py-2 bg-purple-500 text-white rounded-lg font-medium disabled:opacity-50 hover:opacity-90">
                <FiRefreshCw className={scanLoading ? 'animate-spin' : ''} />{scanLoading ? 'Scanning...' : 'Scan WiFi'}
              </button>
            </div>
            {wifiResults && (
              <div className="mb-4"><div className="flex gap-4 mb-4">
                <div className="bg-cyber-dark p-3 rounded"><p className="text-cyber-primary font-bold text-xl">{wifiResults.total_networks}</p><p className="text-gray-400 text-sm">Networks</p></div>
                <div className="bg-cyber-dark p-3 rounded"><p className="text-green-400 font-bold text-xl">{wifiResults.trusted}</p><p className="text-gray-400 text-sm">Trusted</p></div>
                <div className="bg-cyber-dark p-3 rounded"><p className="text-red-400 font-bold text-xl">{wifiResults.rogue}</p><p className="text-gray-400 text-sm">Rogue</p></div>
              </div></div>
            )}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {wifiResults ? wifiResults.networks.map((net, i) => (
                <div key={i} className={`bg-cyber-dark p-4 rounded border ${net.status === 'rogue' ? 'border-red-500/30' : net.status === 'trusted' ? 'border-green-500/30' : 'border-gray-500/30'}`}>
                  <div className="flex items-center justify-between mb-2"><span className="text-gray-200 font-medium">{net.ssid || 'Hidden'}</span><span className={`px-2 py-0.5 rounded text-xs ${net.status === 'rogue' ? 'bg-red-500/20 text-red-400' : net.status === 'trusted' ? 'bg-green-500/20 text-green-400' : 'bg-yellow-500/20 text-yellow-400'}`}>{net.status}</span></div>
                  <p className="text-gray-500 text-xs">Ch {net.channel} · {net.security} · {net.vendor}</p>
                  <p className="text-gray-500 text-xs">BSSID: {net.bssid} · Signal: {net.signal} dBm</p>
                </div>
              )) : <p className="text-gray-500 text-sm col-span-3">Click "Scan WiFi" to detect nearby networks</p>}
            </div>
          </div>
          {wifiResults && wifiResults.networks.some(n => n.status === 'rogue' || n.security === 'Open') && (
            <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4">
              <h4 className="text-red-400 font-medium mb-2 flex items-center gap-2"><FiAlertTriangle className="text-red-400" /> Security Alerts</h4>
              {wifiResults.networks.filter(n => n.status === 'rogue' || n.security === 'Open').map((net, i) => (
                <p key={i} className="text-red-300 text-sm">{net.status === 'rogue' ? 'Rogue AP' : 'Open network'}: {net.ssid} ({net.bssid}) — {net.security}</p>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'siem' && (
        <div className="space-y-4">
          <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
            <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2"><FiLink className="text-cyber-primary" /> SIEM Correlation</h3>
            <div className="flex gap-3 mb-4">
              <input type="text" placeholder="Enter indicator to correlate (IP, domain, hash, URL)" value={siemIndicator} onChange={(e) => setSiemIndicator(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleSiemCorrelate()} className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 placeholder-gray-600" />
              <button onClick={handleSiemCorrelate} disabled={scanLoading || !siemIndicator.trim()} className="px-6 py-2 bg-cyber-primary text-cyber-dark rounded-lg font-medium disabled:opacity-50 hover:opacity-90">{scanLoading ? 'Correlating...' : 'Correlate'}</button>
            </div>
            <p className="text-gray-500 text-sm">Correlate indicators across SIEM events, firewall logs, and detection alerts.</p>
          </div>

          {siemResults && (
            <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
              <div className="flex items-center justify-between mb-4">
                <h4 className="text-md font-semibold text-gray-200">Results for: <span className="text-cyber-primary">{siemResults.indicator}</span></h4>
                <span className={`px-2 py-1 rounded text-xs ${siemResults.total_matches > 3 ? 'bg-red-500/20 text-red-400' : siemResults.total_matches > 0 ? 'bg-yellow-500/20 text-yellow-400' : 'bg-green-500/20 text-green-400'}`}>{siemResults.total_matches} matches</span>
              </div>
              <div className="space-y-2">{siemResults.results.map((r, i) => (
                <div key={i} className="bg-cyber-dark p-4 rounded">
                  <div className="flex items-center justify-between"><div><p className="text-gray-200">{r.details}</p><p className="text-gray-500 text-xs mt-1">Source: {r.source} · Type: {r.match_type}</p></div><span className={`px-2 py-1 rounded text-xs ${severityColor(r.severity)}`}>{r.severity}</span></div>
                </div>
              ))}</div>
            </div>
          )}

          <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
            <h4 className="text-md font-semibold text-gray-200 mb-3">Recent SIEM Events</h4>
            {siemEvents && siemEvents.events && siemEvents.events.length > 0 ? (
              <div className="space-y-2">
                {siemEvents.events.map((evt, i) => (
                  <div key={i} className="bg-cyber-dark p-4 rounded">
                    <div className="flex items-center justify-between"><div><p className="text-gray-200">{evt.event_type || evt.details}</p><p className="text-gray-500 text-xs">Source: {evt.source}</p></div><span className={`px-2 py-1 rounded text-xs ${severityColor(evt.severity)}`}>{evt.severity}</span></div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-gray-500 text-sm">No recent SIEM events</p>
            )}
          </div>
        </div>
      )}

      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-lg font-semibold text-gray-200 mb-4">Network Traffic</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
          <div className="bg-cyber-dark p-3 rounded text-center">
            <p className="text-gray-400 text-xs">Flows</p>
            <p className="text-cyber-primary font-bold">{trafficStats?.total_flows ?? 0}</p>
          </div>
          <div className="bg-cyber-dark p-3 rounded text-center">
            <p className="text-gray-400 text-xs">Total Bytes</p>
            <p className="text-cyber-secondary font-bold">{trafficStats ? formatBytes(trafficStats.total_bytes) : '—'}</p>
          </div>
          <div className="bg-cyber-dark p-3 rounded text-center">
            <p className="text-gray-400 text-xs">Packets</p>
            <p className="text-cyber-primary font-bold">{trafficStats?.total_packets ?? 0}</p>
          </div>
          <div className="bg-cyber-dark p-3 rounded text-center">
            <p className="text-gray-400 text-xs">Alerts</p>
            <p className="text-red-400 font-bold">{dashboard?.total_alerts_24h ?? 0}</p>
          </div>
        </div>
        {topTalkers.length > 0 && (
          <div className="mb-4">
            <h4 className="text-sm font-medium text-gray-400 mb-2">Top Talkers</h4>
            <div className="space-y-1">{topTalkers.slice(0, 5).map((t, i) => (
              <div key={i} className="flex items-center justify-between text-sm bg-cyber-dark p-2 rounded">
                <span className="text-gray-300 font-mono">{t.ip}</span>
                <div className="flex items-center gap-3">
                  <span className="text-green-400 flex items-center gap-1"><FiArrowDown className="text-xs" />{formatBytes(t.in)}</span>
                  <span className="text-blue-400 flex items-center gap-1"><FiArrowUp className="text-xs" />{formatBytes(t.out)}</span>
                  <span className="text-gray-500 text-xs">{t.flows} flows</span>
                </div>
              </div>
            ))}</div>
          </div>
        )}
        {protocolData.length > 0 && (
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protocolData}>
                <XAxis dataKey="name" stroke="#666" tick={{ fill: '#999', fontSize: 12 }} />
                <YAxis stroke="#666" tick={{ fill: '#999', fontSize: 12 }} />
                <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
                <Bar dataKey="value" fill="#00ff88" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-cyber-primary/10">
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Timestamp</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Source</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Destination</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Protocol</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Bytes</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Packets</th>
            </tr>
          </thead>
          <tbody className="font-mono">
            {isLoading ? (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-gray-500">Loading...</td></tr>
            ) : flows?.data?.length ? (
              flows.data.map((flow: Record<string, any>, i: number) => (
                <tr key={i} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                  <td className="px-4 py-2 text-gray-400">{flow.timestamp ? new Date(flow.timestamp).toLocaleTimeString() : '—'}</td>
                  <td className="px-4 py-2 text-cyber-secondary">{flow.source_ip}{flow.source_port ? `:${flow.source_port}` : ''}</td>
                  <td className="px-4 py-2 text-cyber-primary">{flow.destination_ip}{flow.destination_port ? `:${flow.destination_port}` : ''}</td>
                  <td className="px-4 py-2 text-gray-300">{flow.protocol}</td>
                  <td className="px-4 py-2 text-gray-300">{flow.bytes ? formatBytes(flow.bytes) : (flow.bytes_in || flow.bytes_out ? `${formatBytes(flow.bytes_in || 0)}/${formatBytes(flow.bytes_out || 0)}` : '—')}</td>
                  <td className="px-4 py-2 text-gray-300">{flow.packets ?? (flow.packets_in || flow.packets_out ? `${flow.packets_in || 0}/${flow.packets_out || 0}` : '—')}</td>
                </tr>
              ))
            ) : (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-gray-500">No flow data available — ingest traffic via POST /api/v1/traffic/ingest</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}