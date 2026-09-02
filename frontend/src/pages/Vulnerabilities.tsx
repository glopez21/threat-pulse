import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { FiSearch, FiShield, FiAlertTriangle, FiX } from 'react-icons/fi'
import api from '../lib/api'
import AnalyzeForwardModal from '../components/AnalyzeForwardModal'
import { Vulnerability, PaginatedResponse } from '../types/api'

const severityColors = {
  info: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  low: 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/20',
  medium: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  high: 'bg-orange-500/10 text-orange-400 border-orange-500/20',
  critical: 'bg-red-500/10 text-red-400 border-red-500/20 animate-pulse',
}

const statusColors: Record<string, string> = {
  open: 'bg-cyber-danger/10 text-cyber-danger',
  in_review: 'bg-yellow-500/10 text-yellow-400',
  analyzed: 'bg-cyber-primary/10 text-cyber-primary',
  fixed: 'bg-cyber-primary/10 text-cyber-primary',
  ignored: 'bg-gray-500/10 text-gray-400',
  resolved: 'bg-green-500/10 text-green-400',
}

export default function Vulnerabilities() {
  const [page] = useState(1)
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('')
  const [showScan, setShowScan] = useState<boolean>(false)
  const [targetIps, setTargetIps] = useState<string>('')
  const [scanType, setScanType] = useState<string>('basic')
  const [modalTarget, setModalTarget] = useState<{
    vuln: Vulnerability
    mode: 'analyze' | 'forward'
  } | null>(null)
  const queryClient = useQueryClient()

  const { data: vulnerabilities, isLoading } = useQuery<PaginatedResponse<Vulnerability>>({
    queryKey: ['vulnerabilities', page, severity, status],
    queryFn: async () => {
      const params = new URLSearchParams({ page: page.toString(), per_page: '20' })
      if (severity) params.append('severity', severity)
      if (status) params.append('status', status)
      const res = await api.get(`/api/vuln/vulnerabilities?${params}`)
      return res.data
    },
  })

  const runScan = useMutation({
    mutationFn: async () => {
      const ips = targetIps.split(',').map((s) => s.trim()).filter(Boolean)
      if (ips.length === 0) throw new Error('Enter at least one target IP')
      const target = await api.post('/api/vuln/scans/targets', {
        name: ips.join(', '),
        ip_address: ips[0],
      })
      await api.post(`/api/vuln/scans/targets/${target.data.id}/scan`, null, {
        params: { scan_type: scanType },
      })
      return ips
    },
    onSuccess: (ips) => {
      toast.success(`Scan started for ${ips.join(', ')}`)
      setShowScan(false)
      setTargetIps('')
      queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] })
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Failed to start scan')
    },
  })

  /** Analyze vulnerability mutation */
  const analyzeVuln = useMutation({
    mutationFn: async ({ id, status, analyst, notes }: { id: string; status: string; analyst: string; notes: string }) => {
      const res = await api.patch(`/api/vuln/vulnerabilities/${id}/analyze`, {
        status,
        analyst,
        notes,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Vulnerability analyzed')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] })
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Failed to analyze')
    },
  })

  /** Forward vulnerability to Augur mutation */
  const forwardVuln = useMutation({
    mutationFn: async ({ id, analyst, notes }: { id: string; analyst: string; notes: string }) => {
      const res = await api.post(`/api/vuln/vulnerabilities/${id}/forward-augur`, {
        analyst,
        notes,
      })
      return res.data
    },
    onSuccess: () => {
      toast.success('Vulnerability forwarded to Augur')
      setModalTarget(null)
      queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] })
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Failed to forward')
    },
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Vulnerabilities</h1>
        <button
          onClick={() => setShowScan((v) => !v)}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 transition-colors"
        >
          <FiSearch />
          <span>Run Scan</span>
        </button>
      </div>

      {showScan && (
        <div className="bg-cyber-darker p-4 rounded-lg border border-cyber-primary/20">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-gray-200">New Vulnerability Scan</h3>
            <button onClick={() => setShowScan(false)} className="text-gray-400 hover:text-gray-200">
              <FiX />
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="md:col-span-1">
              <label className="block text-xs text-gray-400 mb-1">Scan Type</label>
              <select
                value={scanType}
                onChange={(e) => setScanType(e.target.value)}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              >
                <option value="basic">Basic</option>
                <option value="quick">Quick</option>
                <option value="full">Full</option>
                <option value="custom">Custom</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs text-gray-400 mb-1">Target IPs (comma-separated)</label>
              <input
                value={targetIps}
                onChange={(e) => setTargetIps(e.target.value)}
                placeholder="192.168.1.10, 192.168.1.11"
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 mt-3">
            <button
              onClick={() => setShowScan(false)}
              className="px-4 py-2 rounded-lg bg-cyber-dark text-gray-300 hover:bg-cyber-dark/70"
            >
              Cancel
            </button>
            <button
              onClick={() => runScan.mutate()}
              disabled={runScan.isPending}
              className="px-4 py-2 rounded-lg bg-cyber-primary text-cyber-dark hover:bg-cyber-primary/80 disabled:opacity-50"
            >
              {runScan.isPending ? 'Scanning...' : 'Start Scan'}
            </button>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="flex gap-4 bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
        >
          <option value="">All Severities</option>
          <option value="info">Info</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_review">In Review</option>
          <option value="analyzed">Analyzed</option>
          <option value="fixed">Fixed</option>
          <option value="ignored">Ignored</option>
        </select>
      </div>

      {/* Vulnerabilities List */}
      <div className="space-y-4">
        {isLoading ? (
          <div className="text-center py-8 text-gray-500">Loading...</div>
        ) : vulnerabilities?.data.length === 0 ? (
          <div className="text-center py-8 text-gray-500">No vulnerabilities found</div>
        ) : (
          vulnerabilities?.data.map((vuln) => (
            <div key={vuln.id} className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-start justify-between">
                <div className="flex items-start gap-3">
                  {vuln.severity === 'critical' ? (
                    <FiAlertTriangle className="text-2xl text-cyber-danger" />
                  ) : (
                    <FiShield className="text-2xl text-gray-400" />
                  )}
                  <div>
                    <h3 className="font-semibold text-gray-200">{vuln.name}</h3>
                    <p className="text-sm text-gray-400 mt-1">{vuln.description}</p>
                    <div className="flex gap-2 mt-2">
                      {vuln.cve && (
                        <span className="px-2 py-0.5 rounded bg-cyber-secondary/10 text-cyber-secondary text-xs">
                          {vuln.cve}
                        </span>
                      )}
                      <span className="px-2 py-0.5 rounded bg-gray-500/10 text-gray-400 text-xs">
                        {vuln.host}{vuln.port ? `:${vuln.port}` : ''}
                      </span>
                      {vuln.service && (
                        <span className="px-2 py-0.5 rounded bg-gray-500/10 text-gray-400 text-xs">
                          {vuln.service}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <div className="flex gap-2">
                  <span className={`px-2 py-1 rounded border text-xs ${severityColors[vuln.severity]}`}>
                    {vuln.severity}
                  </span>
                  <span className={`px-2 py-1 rounded text-xs ${statusColors[vuln.status]}`}>
                    {vuln.status}
                  </span>
                  {vuln.forwarded_to_augur && (
                    <span className="px-2 py-1 rounded text-xs bg-cyber-secondary/10 text-cyber-secondary">
                      To Augur
                    </span>
                  )}
                </div>
              </div>
              {vuln.analyst_notes && (
                <p className="text-xs text-gray-500 mt-2 italic border-l-2 border-cyber-primary/30 pl-2">
                  {vuln.analyst_notes}
                  {vuln.analyst && <span className="not-italic text-cyber-primary"> — {vuln.analyst}</span>}
                </p>
              )}
              {vuln.cvss_score && (
                <div className="mt-3 pt-3 border-t border-cyber-primary/10">
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-gray-400">CVSS Score:</span>
                    <span className={`font-semibold ${
                      vuln.cvss_score >= 9? 'text-cyber-danger' :
                      vuln.cvss_score >= 7 ? 'text-cyber-warning' :
                      vuln.cvss_score >= 4 ? 'text-yellow-400' : 'text-cyber-primary'
                    }`}>
                      {vuln.cvss_score.toFixed(1)}
                    </span>
                  </div>
                </div>
              )}
              <div className="flex gap-2 mt-3 pt-3 border-t border-cyber-primary/10">
                <button
                  onClick={() => setModalTarget({ vuln, mode: 'analyze' })}
                  disabled={analyzeVuln.isPending || forwardVuln.isPending}
                  className="px-3 py-1.5 bg-cyber-dark rounded-lg text-xs text-cyber-primary hover:bg-cyber-primary/10 disabled:opacity-50"
                >
                  Analyze
                </button>
                <button
                  onClick={() => setModalTarget({ vuln, mode: 'forward' })}
                  disabled={forwardVuln.isPending || vuln.forwarded_to_augur}
                  className="px-3 py-1.5 bg-cyber-dark rounded-lg text-xs text-cyber-secondary hover:bg-cyber-secondary/10 disabled:opacity-50"
                >
                  Forward to Augur
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Analyze / Forward Modal */}
      {modalTarget && (
        <AnalyzeForwardModal
          isOpen={!!modalTarget}
          mode={modalTarget.mode}
          itemLabel="vulnerability"
          currentStatus={modalTarget.vuln.status}
          onAnalyze={(status, analyst, notes) =>
            analyzeVuln.mutate({ id: modalTarget.vuln.id, status, analyst, notes })
          }
          onForward={(analyst, notes) =>
            forwardVuln.mutate({ id: modalTarget.vuln.id, analyst, notes })
          }
          onClose={() => setModalTarget(null)}
          isBusy={analyzeVuln.isPending || forwardVuln.isPending}
        />
      )}
    </div>
  )
}