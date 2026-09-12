import { useMemo, useState } from 'react'
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query'
import { FiSearch, FiDownload, FiRefreshCw, FiShield, FiPlus, FiToggleLeft, FiToggleRight, FiAlertTriangle } from 'react-icons/fi'
import toast from 'react-hot-toast'
import api, { correlationApi } from '../lib/api'
import { LogEntry, PaginatedResponse, CorrelationAlert } from '../types/api'
import AnalyzeForwardModal from '../components/AnalyzeForwardModal'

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
  const [activeTab, setActiveTab] = useState<'logs' | 'rules' | 'correlation'>('logs')
  const [rules, setRules] = useState<DetectionRule[]>(mockRules)
  const queryClient = useQueryClient()
  const [modalTarget, setModalTarget] = useState<{
    alert: CorrelationAlert
    mode: 'analyze' | 'forward'
  } | null>(null)

  const { data: logs, isLoading, refetch } = useQuery<PaginatedResponse<LogEntry>>({
    queryKey: ['logs', page, level, source],
    queryFn: async () => {
      const params = new URLSearchParams({ skip: ((page - 1) * 50).toString(), limit: '50' })
      if (level) params.append('level', level)
      if (source) params.append('source', source)
      const res = await api.get(`/api/siem/logs?${params}`)
      const items: LogEntry[] = Array.isArray(res.data) ? res.data : []
      return {
        data: items,
        total: items.length,
        page,
        per_page: 50,
        total_pages: Math.ceil(items.length / 50) || 1,
      }
    },
    refetchInterval: 15000,
  })

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (logs?.data || []).filter((l) =>
      !q ||
      l.message?.toLowerCase().includes(q) ||
      l.source?.toLowerCase().includes(q) ||
      (l.ip_address || l.source_ip || '').toLowerCase().includes(q)
    )
  }, [logs?.data, search])

  const { data: correlationAlerts } = useQuery<CorrelationAlert[]>({
    queryKey: ['correlation-alerts'],
    queryFn: async () => {
      const res = await correlationApi.get('/api/v1/alerts?limit=50')
      return res.data
    },
    enabled: activeTab === 'correlation',
    refetchInterval: 10000,
  })

  /** Analyze correlation alert mutation */
  const analyzeCorrelation = useMutation({
    mutationFn: async ({ id, status, analyst, notes }: { id: number; status: string; analyst: string; notes: string }) => {
      const res = await correlationApi.patch(`/api/v1/alerts/${id}/analyze`, { status, analyst, notes })
      return res.data
    },
    onSuccess: () => {
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['correlation-alerts'] })
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Failed to analyze')
    },
  })

  /** Forward correlation alert to Augur mutation */
  const forwardCorrelation = useMutation({
    mutationFn: async ({ id, analyst, notes }: { id: number; analyst: string; notes: string }) => {
      const res = await correlationApi.post(`/api/v1/alerts/${id}/forward-augur`, { analyst, notes })
      return res.data
    },
    onSuccess: () => {
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['correlation-alerts'] })
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Failed to forward')
    },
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
        <button
          onClick={() => setActiveTab('correlation')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'correlation' 
              ? 'bg-cyber-primary text-cyber-dark' 
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          <FiAlertTriangle className="inline mr-2" />
          Correlation
        </button>
      </div>

      {activeTab === 'logs' && (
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
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-gray-500">
                    No results{search.trim() ? ` for "${search.trim()}"` : ''}
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors">
                    <td className="px-4 py-2 text-gray-400">
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-2">
                      <span className={`uppercase text-xs font-semibold ${levelColors[log.level.toLowerCase() as keyof typeof levelColors] || 'text-gray-400'}`}>
                        {log.level}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-gray-300">{log.source}</td>
                    <td className="px-4 py-2 text-gray-200">{log.message}</td>
                    <td className="px-4 py-2 text-cyber-secondary">{log.ip_address || log.source_ip || '-'}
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
      )}

      {activeTab === 'rules' && (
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

      {activeTab === 'correlation' && (
        /* Correlation Alerts Tab */
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-gray-400 text-sm">Multi-event attack pattern detection via correlation rules</p>
          </div>
          <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
            <table className="w-full">
              <thead>
                <tr className="border-b border-cyber-primary/10">
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Time</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Rule</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Severity</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Message</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Attack Phase</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Risk Score</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Status</th>
                  <th className="px-4 py-3 text-left text-gray-400 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {correlationAlerts?.map((alert) => (
                  <tr key={alert.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                    <td className="px-4 py-2 text-gray-400 text-sm">
                      {new Date(alert.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2 text-gray-200">{alert.rule_name}</td>
                    <td className="px-4 py-2">
                      <span className={`px-2 py-1 rounded text-xs ${
                        alert.severity === 'critical' ? 'bg-red-500/10 text-red-400' :
                        alert.severity === 'high' ? 'bg-orange-500/10 text-orange-400' :
                        alert.severity === 'medium' ? 'bg-yellow-500/10 text-yellow-400' :
                        'bg-blue-500/10 text-blue-400'
                      }`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-gray-300 max-w-md truncate">{alert.message}</td>
                    <td className="px-4 py-2 text-cyber-secondary">{alert.attack_phase || '-'}</td>
                    <td className="px-4 py-2">
                      <span className={`px-2 py-1 rounded text-xs ${
                        alert.risk_score >= 75 ? 'bg-red-500/20 text-red-400' :
                        alert.risk_score >= 50 ? 'bg-orange-500/20 text-orange-400' :
                        'bg-gray-500/20 text-gray-400'
                      }`}>
                        {alert.risk_score}
                      </span>
                    </td>
                    <td className="px-4 py-2">
                      <span className="flex items-center gap-2 text-xs">
                        <span className={`px-2 py-0.5 rounded ${
                          alert.status === 'analyzed' ? 'bg-cyber-primary/10 text-cyber-primary' :
                          alert.status === 'in_review' ? 'bg-yellow-500/10 text-yellow-400' :
                          alert.status === 'resolved' ? 'bg-green-500/10 text-green-400' :
                          alert.status === 'acknowledged' ? 'bg-blue-500/10 text-blue-400' :
                          'bg-red-500/10 text-red-400'
                        }`}>
                          {alert.status}
                        </span>
                        {alert.forwarded_to_augur && (
                          <span className="text-cyber-secondary">To Augur</span>
                        )}
                      </span>
                    </td>
                    <td className="px-4 py-2">
                      <div className="flex gap-1">
                        <button
                          onClick={() => setModalTarget({ alert, mode: 'analyze' })}
                          disabled={analyzeCorrelation.isPending || forwardCorrelation.isPending}
                          className="px-2 py-1 bg-cyber-dark rounded text-xs text-cyber-primary hover:bg-cyber-primary/10 disabled:opacity-50"
                        >
                          Analyze
                        </button>
                        <button
                          onClick={() => setModalTarget({ alert, mode: 'forward' })}
                          disabled={forwardCorrelation.isPending || alert.forwarded_to_augur}
                          className="px-2 py-1 bg-cyber-dark rounded text-xs text-cyber-secondary hover:bg-cyber-secondary/10 disabled:opacity-50"
                        >
                          Forward
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {(!correlationAlerts || correlationAlerts.length === 0) && (
              <div className="px-4 py-8 text-center text-gray-500">
                No correlation alerts
              </div>
            )}
          </div>
        </div>
      )}

      {/* Analyze / Forward Modal */}
      {modalTarget && (
        <AnalyzeForwardModal
          isOpen={!!modalTarget}
          mode={modalTarget.mode}
          itemLabel={`correlation alert #${modalTarget.alert.id}`}
          currentStatus={modalTarget.alert.status}
          onAnalyze={(status, analyst, notes) =>
            analyzeCorrelation.mutate({ id: modalTarget.alert.id, status, analyst, notes })
          }
          onForward={(analyst, notes) =>
            forwardCorrelation.mutate({ id: modalTarget.alert.id, analyst, notes })
          }
          onClose={() => setModalTarget(null)}
          isBusy={analyzeCorrelation.isPending || forwardCorrelation.isPending}
        />
      )}
    </div>
  )
}
