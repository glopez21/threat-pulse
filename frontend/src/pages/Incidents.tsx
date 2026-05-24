import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiSearch, FiPlus, FiEye, FiCheck, FiClock } from 'react-icons/fi'
import api from '../lib/api'
import { Incident, PaginatedResponse } from '../types/api'
import toast from 'react-hot-toast'

const severityColors = {
  low: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  medium: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  high: 'bg-orange-500/10 text-orange-400 border-orange-500/20',
  critical: 'bg-red-500/10 text-red-400 border-red-500/20',
}

const statusColors = {
  new: 'bg-cyber-danger/10 text-cyber-danger',
  investigating: 'bg-cyber-warning/10 text-cyber-warning',
  resolved: 'bg-cyber-primary/10 text-cyber-primary',
  closed: 'bg-gray-500/10 text-gray-400',
}

const slaColors: Record<string, string> = {
  on_track: 'text-cyber-primary',
  at_risk: 'text-cyber-warning',
  breached: 'text-cyber-danger',
}

const categoryOptions = [
  'Malware', 'Phishing', 'Ransomware', 'Data Breach', 'DDoS', 
  'Unauthorized Access', 'Insider Threat', 'Network Intrusion', 'Other'
]

export default function Incidents() {
  const [page, setPage] = useState(1)
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('')
  const [category, setCategory] = useState<string>('')
  const [search, setSearch] = useState('')
  const queryClient = useQueryClient()

  const { data: incidents, isLoading, isError } = useQuery<PaginatedResponse<Incident>>({
    queryKey: ['incidents', page, severity, status],
    queryFn: async () => {
      const params = new URLSearchParams({ page: page.toString(), per_page: '10' })
      if (severity) params.append('severity', severity)
      if (status) params.append('status', status)
      const res = await api.get(`/api/incidents?${params}`)
      return res.data?.data ? res.data : { data: [], total: 0, page, per_page: 10 }
    },
  })

  const updateMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) => {
      await api.patch(`/api/incidents/${id}/status`, { status })
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents'] })
      toast.success('Incident updated')
    },
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Incidents</h1>
        <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 transition-colors">
          <FiPlus />
          <span>New Incident</span>
        </button>
      </div>

      {/* Filters */}
      <div className="flex gap-4 bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <div className="flex-1 relative">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            type="text"
            placeholder="Search incidents..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
        >
          <option value="">All Severities</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
        >
          <option value="">All Statuses</option>
          <option value="new">New</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="closed">Closed</option>
        </select>
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
        >
          <option value="">All Categories</option>
          {categoryOptions.map(cat => (
            <option key={cat} value={cat}>{cat}</option>
          ))}
        </select>
      </div>

      {/* Incidents Table */}
      <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-cyber-primary/10">
              <th className="px-4 py-3 text-left text-gray-400 font-medium">ID</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Title</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Category</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Severity</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Status</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">SLA</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Assigned</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Created</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={9} className="px-4 py-8 text-center text-gray-500">
                  Loading...
                </td>
              </tr>
            ) : isError ? (
              <tr>
                <td colSpan={9} className="px-4 py-8 text-center text-gray-500">
                  Unable to load incidents
                </td>
              </tr>
            ) : !incidents?.data.length ? (
              <tr>
                <td colSpan={9} className="px-4 py-8 text-center text-gray-500">
                  No incidents found
                </td>
              </tr>
            ) : (
              incidents?.data.map((incident) => (
                <tr key={incident.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5 transition-colors">
                  <td className="px-4 py-3 text-gray-300 font-mono">#{incident.id.slice(0, 8)}</td>
                  <td className="px-4 py-3 text-gray-200">{incident.title}</td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-1 rounded bg-cyber-primary/10 text-cyber-primary text-xs">
                      {incident.category || 'Other'}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-1 rounded border text-xs ${severityColors[incident.severity]}`}>
                      {incident.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`px-2 py-1 rounded text-xs ${statusColors[incident.status]}`}>
                      {incident.status}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {(incident as any).sla_status ? (
                      <div className="flex items-center gap-1">
                        <FiClock className={`text-xs ${slaColors[(incident as any).sla_status] || 'text-gray-400'}`} />
                        <span className={`text-xs capitalize ${slaColors[(incident as any).sla_status] || 'text-gray-400'}`}>
                          {(incident as any).sla_status.replace('_', ' ')}
                        </span>
                      </div>
                    ) : (
                      <span className="text-gray-500 text-xs">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-gray-400">{incident.assigned_to || 'Unassigned'}</td>
                  <td className="px-4 py-3 text-gray-400">
                    {new Date(incident.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex gap-2">
                      <button className="p-1 hover:text-cyber-primary transition-colors" title="View">
                        <FiEye />
                      </button>
                      {incident.status !== 'resolved' && (
                        <button
                          onClick={() => updateMutation.mutate({ id: incident.id, status: 'resolved' })}
                          className="p-1 hover:text-cyber-primary transition-colors"
                          title="Resolve"
                        >
                          <FiCheck />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {/* Pagination */}
        {incidents && incidents.total_pages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 border-t border-cyber-primary/10">
            <span className="text-gray-400 text-sm">
              Showing {((page - 1) * 10) + 1} to {Math.min(page * 10, incidents.total)} of {incidents.total}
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
                onClick={() => setPage(p => Math.min(incidents.total_pages, p + 1))}
                disabled={page === incidents.total_pages}
                className="px-3 py-1 rounded border border-cyber-primary/20 text-gray-300 disabled:opacity-50 hover:border-cyber-primary transition-colors"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}