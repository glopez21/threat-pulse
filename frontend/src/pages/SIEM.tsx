import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiSearch, FiDownload, FiRefreshCw, FiShield, FiPlus, FiToggleLeft, FiToggleRight } from 'react-icons/fi'
import api from '../lib/api'
import { LogEntry, PaginatedResponse } from '../types/api'

const levelColors = {
  debug: 'text-gray-400',
  info: 'text-cyber-secondary',
  warning: 'text-cyber-warning',
  error: 'text-cyber-danger',
  critical: 'text-cyber-danger font-semibold',
}

interface DetectionRule {
  id: string
  name: string
  pattern: string
  severity: string
  enabled: boolean
  matches: number
}

const mockRules: DetectionRule[] = [
  { id: '1', name: 'Failed Login Attempts', pattern: 'Failed login|Authentication failed', severity: 'high', enabled: true, matches: 145 },
  { id: '2', name: 'SQL Injection', pattern: 'SELECT.*FROM|UNION.*SELECT', severity: 'critical', enabled: true, matches: 23 },
  { id: '3', name: 'Port Scan Detection', pattern: 'SYN.*FIN|SYN.*Xmas', severity: 'medium', enabled: true, matches: 89 },
  { id: '4', name: 'Brute Force Attack', pattern: '401|403.*repeated', severity: 'high', enabled: true, matches: 12 },
  { id: '5', name: 'Malware Signature', pattern: 'malicious|infected', severity: 'critical', enabled: false, matches: 0 },
]

export default function SIEM() {
  const [page, setPage] = useState(1)
  const [level, setLevel] = useState<string>('')
  const [source, setSource] = useState<string>('')
  const [search, setSearch] = useState('')
  const [activeTab, setActiveTab] = useState<'logs' | 'rules'>('logs')
  const [rules, setRules] = useState<DetectionRule[]>(mockRules)

  const { data: logs, isLoading, refetch } = useQuery<PaginatedResponse<LogEntry>>({
    queryKey: ['logs', page, level, source],
    queryFn: async () => {
      const params = new URLSearchParams({ page: page.toString(), per_page: '50' })
      if (level) params.append('level', level)
      if (source) params.append('source', source)
      const res = await api.get(`/api/siem/logs?${params}`)
      return res.data
    },
    refetchInterval: 5000,
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">SIEM Logs</h1>
        <div className="flex gap-2">
          <button
            onClick={() => refetch()}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary transition-colors"
          >
            <FiRefreshCw />
            <span>Refresh</span>
          </button>
          <button className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary transition-colors">
            <FiDownload />
            <span>Export</span>
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 bg-cyber-darker p-1 rounded-lg border border-cyber-primary/10 w-fit">
        <button
          onClick={() => setActiveTab('logs')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'logs' 
              ? 'bg-cyber-primary text-cyber-dark' 
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          <FiSearch className="inline mr-2" />
          Logs
        </button>
        <button
          onClick={() => setActiveTab('rules')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'rules' 
              ? 'bg-cyber-primary text-cyber-dark' 
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          <FiShield className="inline mr-2" />
          Detection Rules ({rules.filter(r => r.enabled).length})
        </button>
      </div>

      {activeTab === 'logs' ? (
      <>
      {/* Filters */}
      <div className="flex gap-4 bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <div className="flex-1 relative">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            type="text"
            placeholder="Search logs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
          />
        </div>
        <select
          value={level}
          onChange={(e) => setLevel(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
        >
          <option value="">All Levels</option>
          <option value="debug">Debug</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="error">Error</option>
          <option value="critical">Critical</option>
        </select>
        <select
          value={source}
          onChange={(e) => setSource(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
        >
          <option value="">All Sources</option>
          <option value="firewall">Firewall</option>
          <option value="ids">IDS</option>
          <option value="webserver">Web Server</option>
          <option value="auth">Auth Service</option>
        </select>
      </div>

      {/* Logs Table */}
      <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-cyber-primary/10">
                <th className="px-4 py-3 text-left text-gray-400 font-medium w-40">Timestamp</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium w-24">Level</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium w-32">Source</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium">Message</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium w-32">Source IP</th>
              </tr>
            </thead>
            <tbody className="font-mono">
              {isLoading ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-gray-500">
                    Loading...
                  </td>
                </tr>
              ) : logs?.data.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-gray-500">
                    No logs found
                  </td>
                </tr>
              ) : (
                logs?.data.map((log) => (
                  <tr key={log.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors">
                    <td className="px-4 py-2 text-gray-400">
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-2">
                      <span className={`uppercase text-xs font-semibold ${levelColors[log.level]}`}>
                        {log.level}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-gray-300">{log.source}</td>
                    <td className="px-4 py-2 text-gray-200">{log.message}</td>
                    <td className="px-4 py-2 text-cyber-secondary">{log.source_ip || '-'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {logs && logs.total_pages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 border-t border-cyber-primary/10">
            <span className="text-gray-400 text-sm">
              Showing {((page - 1) * 50) + 1} to {Math.min(page * 50, logs.total)} of {logs.total}
            </span>
            <div className="flex gap-2">
              <button
                onClick={() => setPage(p => Math.max(1, p - 1))}
                disabled={page === 1}
                className="px-3 py-1 rounded border border-cyber-primary/20 text-gray-300 disabled:opacity-50 hover:border-cyber-primary transition-colors"
              >
                Previous
              </button>
              <button
                onClick={() => setPage(p => Math.min(logs.total_pages, p + 1))}
                disabled={page === logs.total_pages}
                className="px-3 py-1 rounded border border-cyber-primary/20 text-gray-300 disabled:opacity-50 hover:border-cyber-primary transition-colors"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
      </>
      ) : (
        /* Detection Rules Tab */
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-gray-400 text-sm">Custom detection rules for log analysis</p>
            <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80">
              <FiPlus />
              <span>Add Rule</span>
            </button>
          </div>

          {/* Rules List */}
          <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
            <table className="w-full">
              <thead>
                <tr className="border-b border-cyber-primary/10">
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Status</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Rule Name</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Pattern</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Severity</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Matches</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                    <td className="px-4 py-3">
                      <button
                        onClick={() => setRules(rules.map(r => 
                          r.id === rule.id ? { ...r, enabled: !r.enabled } : r
                        ))}
                        className="text-cyber-primary"
                      >
                        {rule.enabled ? <FiToggleRight className="text-2xl" /> : <FiToggleLeft className="text-2xl text-gray-500" />}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-gray-200 font-medium">{rule.name}</td>
                    <td className="px-4 py-3 text-gray-400 font-mono text-sm">{rule.pattern}</td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-1 rounded text-xs ${
                        rule.severity === 'critical' ? 'bg-red-500/10 text-red-400' :
                        rule.severity === 'high' ? 'bg-orange-500/10 text-orange-400' :
                        'bg-yellow-500/10 text-yellow-400'
                      }`}>
                        {rule.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-gray-400">{rule.matches}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}