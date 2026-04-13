import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiSearch, FiShield, FiAlertTriangle } from 'react-icons/fi'
import api from '../lib/api'
import { Vulnerability, PaginatedResponse } from '../types/api'

const severityColors = {
  info: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  low: 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/20',
  medium: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  high: 'bg-orange-500/10 text-orange-400 border-orange-500/20',
  critical: 'bg-red-500/10 text-red-400 border-red-500/20 animate-pulse',
}

const statusColors = {
  open: 'bg-cyber-danger/10 text-cyber-danger',
  fixed: 'bg-cyber-primary/10 text-cyber-primary',
  ignored: 'bg-gray-500/10 text-gray-400',
}

export default function Vulnerabilities() {
  const [page] = useState(1)
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('')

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

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Vulnerabilities</h1>
        <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 transition-colors">
          <FiSearch />
          <span>Run Scan</span>
        </button>
      </div>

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
                </div>
              </div>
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
            </div>
          ))
        )}
      </div>
    </div>
  )
}