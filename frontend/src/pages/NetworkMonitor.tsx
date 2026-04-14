import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiGlobe as FiNetwork, FiRefreshCw, FiSearch, FiAlertTriangle, FiShield, FiLock, FiWifi, FiLink, FiTarget } from 'react-icons/fi'
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts'
import api from '../lib/api'
import { NetworkFlow, PaginatedResponse } from '../types/api'

type ScannerTab = 'overview' | 'port' | 'vuln' | 'threat' | 'wifi' | 'siem'

export default function NetworkMonitor() {
  const [page] = useState(1)
  const [activeTab, setActiveTab] = useState<ScannerTab>('overview')
  const [scanHost, setScanHost] = useState('')
  const [scanLoading, setScanLoading] = useState(false)
  const [scanResults, setScanResults] = useState<any>(null)

  const { data: flows, isLoading, refetch } = useQuery<PaginatedResponse<NetworkFlow>>({
    queryKey: ['network-flows', page],
    queryFn: async () => {
      const res = await api.get(`/api/network/flows?page=${page}&per_page=20`)
      return res.data
    },
    refetchInterval: 10000,
  })

  const { data: alerts } = useQuery({
    queryKey: ['threat-alerts'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/v1/detect/alerts')
        return res.data
      } catch {
        return []
      }
    },
    refetchInterval: 30000,
  })

  const handlePortScan = async () => {
    if (!scanHost.trim()) return
    setScanLoading(true)
    setScanResults(null)
    try {
      const res = await api.post('/api/v1/scanner/scan', {
        host: scanHost,
        quick: true
      })
      setScanResults(res.data)
    } catch (err) {
      console.error('Scan failed:', err)
    } finally {
      setScanLoading(false)
    }
  }

  const handleVulnScan = async () => {
    if (!scanHost.trim()) return
    setScanLoading(true)
    setScanResults(null)
    try {
      const res = await api.post('/api/v1/vuln/scan', {
        host: scanHost,
        port: 443
      })
      setScanResults(res.data)
    } catch (err) {
      console.error('Vuln scan failed:', err)
    } finally {
      setScanLoading(false)
    }
  }

  const tabs = [
    { id: 'overview', label: 'Overview', icon: FiActivity },
    { id: 'port', label: 'Port Scan', icon: FiTarget },
    { id: 'vuln', label: 'Vuln Scan', icon: FiLock },
    { id: 'threat', label: 'Threats', icon: FiAlertTriangle },
    { id: 'wifi', label: 'WiFi', icon: FiWifi },
    { id: 'siem', label: 'SIEM', icon: FiLink },
  ]

  const trafficData = [
    { time: '00:00', bytes: 1200000, packets: 4500 },
    { time: '04:00', bytes: 800000, packets: 2800 },
    { time: '08:00', bytes: 2100000, packets: 7800 },
    { time: '12:00', bytes: 3400000, packets: 12400 },
    { time: '16:00', bytes: 2900000, packets: 10200 },
    { time: '20:00', bytes: 1800000, packets: 6400 },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Network Monitor</h1>
        <button
          onClick={() => refetch()}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary transition-colors"
        >
          <FiRefreshCw />
          <span>Refresh</span>
        </button>
      </div>

      {/* Tab Navigation */}
      <div className="flex gap-2 border-b border-cyber-primary/20 pb-2 overflow-x-auto">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id as ScannerTab)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm whitespace-nowrap transition-colors ${
              activeTab === tab.id
                ? 'bg-cyber-primary text-cyber-dark'
                : 'text-gray-400 hover:text-gray-200 hover:bg-cyber-dark'
            }`}
          >
            <tab.icon className="text-lg" />
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && (
        <>
          {/* Stats */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiActivity className="text-2xl text-cyber-primary" />
                <div>
                  <p className="text-gray-400 text-sm">Active Connections</p>
                  <p className="text-xl font-bold text-gray-200">1,234</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiNetwork className="text-2xl text-cyber-secondary" />
                <div>
                  <p className="text-gray-400 text-sm">Bandwidth (Mbps)</p>
                  <p className="text-xl font-bold text-gray-200">845.6</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiActivity className="text-2xl text-cyber-warning" />
                <div>
                  <p className="text-gray-400 text-sm">Packets/sec</p>
                  <p className="text-xl font-bold text-gray-200">12,456</p>
                </div>
              </div>
            </div>
            <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-center gap-3">
                <FiWifi className="text-2xl text-cyber-danger" />
                <div>
                  <p className="text-gray-400 text-sm">Anomalies</p>
                  <p className="text-xl font-bold text-gray-200">{(alerts as any[])?.length || 0}</p>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {activeTab === 'port' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2">
            <FiTarget className="text-cyber-primary" />
            Port Scanner
          </h3>
          <div className="flex gap-3 mb-4">
            <input
              type="text"
              placeholder="Enter hostname or IP..."
              value={scanHost}
              onChange={(e) => setScanHost(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handlePortScan()}
              className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
            />
            <button
              onClick={handlePortScan}
              disabled={scanLoading || !scanHost.trim()}
              className="px-6 py-2 bg-cyber-primary text-cyber-dark rounded-lg font-medium disabled:opacity-50"
            >
              {scanLoading ? 'Scanning...' : 'Scan'}
            </button>
          </div>
          {scanResults && (
            <div className="mt-4">
              <p className="text-gray-400 mb-2">
                Found {scanResults.open_ports} open ports out of {scanResults.total_ports_scanned} scanned
              </p>
              <div className="bg-cyber-dark rounded-lg p-4 overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="text-left text-gray-400 text-sm">
                      <th className="pb-2">Port</th>
                      <th className="pb-2">Status</th>
                      <th className="pb-2">Service</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanResults.results?.map((result: any, idx: number) => (
                      <tr key={idx} className="border-t border-cyber-primary/10">
                        <td className="py-2 text-cyber-primary font-mono">{result.port}</td>
                        <td className="py-2 text-green-400">Open</td>
                        <td className="py-2 text-gray-300">{result.service}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'vuln' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2">
            <FiLock className="text-cyber-secondary" />
            Vulnerability Scanner
          </h3>
          <div className="flex gap-3 mb-4">
            <input
              type="text"
              placeholder="Enter hostname or IP..."
              value={scanHost}
              onChange={(e) => setScanHost(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleVulnScan()}
              className="flex-1 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
            />
            <button
              onClick={handleVulnScan}
              disabled={scanLoading || !scanHost.trim()}
              className="px-6 py-2 bg-cyber-secondary text-cyber-dark rounded-lg font-medium disabled:opacity-50"
            >
              {scanLoading ? 'Scanning...' : 'Scan'}
            </button>
          </div>
          {scanResults && (
            <div className="mt-4">
              <div className="flex gap-4 mb-4">
                <div className="bg-cyber-dark p-3 rounded">
                  <p className="text-cyber-danger font-bold text-xl">{scanResults.critical + scanResults.high}</p>
                  <p className="text-gray-400 text-sm">Critical/High</p>
                </div>
                <div className="bg-cyber-dark p-3 rounded">
                  <p className="text-cyber-warning font-bold text-xl">{scanResults.medium}</p>
                  <p className="text-gray-400 text-sm">Medium</p>
                </div>
                <div className="bg-cyber-dark p-3 rounded">
                  <p className="text-gray-400 font-bold text-xl">{scanResults.low}</p>
                  <p className="text-gray-400 text-sm">Low</p>
                </div>
              </div>
              {scanResults.results?.length > 0 ? (
                <div className="space-y-2">
                  {scanResults.results.map((vuln: any, idx: number) => (
                    <div key={idx} className={`p-3 rounded border ${
                      vuln.severity === 'critical' || vuln.severity === 'high' ? 'border-cyber-danger/30 bg-cyber-danger/10' :
                      vuln.severity === 'medium' ? 'border-cyber-warning/30 bg-cyber-warning/10' :
                      'border-cyber-primary/10'
                    }`}>
                      <div className="flex justify-between">
                        <span className="text-gray-200 font-medium">{vuln.name}</span>
                        <span className={`px-2 py-0.5 rounded text-xs ${
                          vuln.severity === 'critical' ? 'bg-cyber-danger text-white' :
                          vuln.severity === 'high' ? 'bg-red-500 text-white' :
                          vuln.severity === 'medium' ? 'bg-cyber-warning text-black' :
                          'bg-gray-500 text-white'
                        }`}>{vuln.severity}</span>
                      </div>
                      <p className="text-gray-400 text-sm mt-1">{vuln.description}</p>
                      {vuln.details && <p className="text-gray-500 text-xs mt-1">{vuln.details}</p>}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-green-400">No vulnerabilities found!</p>
              )}
            </div>
          )}
        </div>
      )}

      {activeTab === 'threat' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2">
            <FiAlertTriangle className="text-cyber-warning" />
            Threat Detection
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
            <div className="bg-cyber-dark p-3 rounded text-center">
              <FiSearch className="text-2xl text-cyber-primary mx-auto mb-2" />
              <p className="text-gray-400 text-xs">SQL Injection</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded text-center">
              <FiAlertTriangle className="text-2xl text-cyber-warning mx-auto mb-2" />
              <p className="text-gray-400 text-xs">XSS Attempt</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded text-center">
              <FiShield className="text-2xl text-cyber-danger mx-auto mb-2" />
              <p className="text-gray-400 text-xs">Brute Force</p>
            </div>
            <div className="bg-cyber-dark p-3 rounded text-center">
              <FiActivity className="text-2xl text-cyber-secondary mx-auto mb-2" />
              <p className="text-gray-400 text-xs">Port Scan</p>
            </div>
          </div>
          <p className="text-gray-500 text-sm">Real-time threat detection analyzes network flows and logs for suspicious patterns.</p>
        </div>
      )}

      {activeTab === 'wifi' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2">
            <FiWifi className="text-cyber-secondary" />
            WiFi / Rogue AP Detection
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            <div className="bg-cyber-dark p-4 rounded">
              <div className="flex items-center gap-2 mb-2">
                <FiShield className="text-green-400" />
                <span className="text-gray-200">Corporate-Secure</span>
              </div>
              <p className="text-gray-500 text-xs">Channel 6 • WPA2 • Cisco</p>
              <p className="text-green-400 text-xs mt-1">Trusted</p>
            </div>
            <div className="bg-cyber-dark p-4 rounded">
              <div className="flex items-center gap-2 mb-2">
                <FiShield className="text-green-400" />
                <span className="text-gray-200">Guest-Network</span>
              </div>
              <p className="text-gray-500 text-xs">Channel 11 • WPA2 • Cisco</p>
              <p className="text-green-400 text-xs mt-1">Trusted</p>
            </div>
            <div className="bg-cyber-dark p-4 rounded border border-cyber-danger/30">
              <div className="flex items-center gap-2 mb-2">
                <FiAlertTriangle className="text-cyber-danger" />
                <span className="text-gray-200">Free-WiFi</span>
              </div>
              <p className="text-gray-500 text-xs">Channel 1 • Open • Unknown</p>
              <p className="text-cyber-danger text-xs mt-1">Rogue AP Detected</p>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'siem' && (
        <div className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/10">
          <h3 className="text-lg font-semibold text-gray-200 mb-4 flex items-center gap-2">
            <FiLink className="text-cyber-primary" />
            SIEM Correlation
          </h3>
          <div className="space-y-3">
            <div className="bg-cyber-dark p-4 rounded">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-200">Failed Login Attempts</p>
                  <p className="text-gray-500 text-xs">Source: SIEM-Auth</p>
                </div>
                <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 rounded text-xs">Medium</span>
              </div>
            </div>
            <div className="bg-cyber-dark p-4 rounded">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-200">Suspicious Traffic Pattern</p>
                  <p className="text-gray-500 text-xs">Source: SIEM-IDS</p>
                </div>
                <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs">High</span>
              </div>
            </div>
            <div className="bg-cyber-dark p-4 rounded">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-200">Large Data Transfer</p>
                  <p className="text-gray-500 text-xs">Source: SIEM-DLP</p>
                </div>
                <span className="px-2 py-1 bg-cyber-danger/20 text-cyber-danger rounded text-xs">Critical</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Traffic Chart */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-lg font-semibold text-gray-200 mb-4">Network Traffic (Last 24h)</h3>
        <ResponsiveContainer width="100%" height={200}>
          <LineChart data={trafficData}>
            <XAxis dataKey="time" stroke="#666" />
            <YAxis stroke="#666" />
            <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
            <Line type="monotone" dataKey="bytes" stroke="#00ff88" strokeWidth={2} name="Bytes" />
            <Line type="monotone" dataKey="packets" stroke="#00ccff" strokeWidth={2} name="Packets" />
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* Network Flows */}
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
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                  Loading...
                </td>
              </tr>
            ) : flows?.data.map((flow) => (
              <tr key={flow.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                <td className="px-4 py-2 text-gray-400">{new Date(flow.timestamp).toLocaleTimeString()}</td>
                <td className="px-4 py-2 text-cyber-secondary">{flow.source_ip}:{flow.source_port}</td>
                <td className="px-4 py-2 text-cyber-primary">{flow.destination_ip}:{flow.destination_port}</td>
                <td className="px-4 py-2 text-gray-300">{flow.protocol}</td>
                <td className="px-4 py-2 text-gray-300">{(flow.bytes / 1024).toFixed(2)} KB</td>
                <td className="px-4 py-2 text-gray-300">{flow.packets}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}