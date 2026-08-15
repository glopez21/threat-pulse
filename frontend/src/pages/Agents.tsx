import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiCpu, FiPlus, FiTrash2, FiRefreshCw, FiCopy, FiCheck, FiMonitor } from 'react-icons/fi'
import api from '../lib/api'
import toast from 'react-hot-toast'

interface Agent {
  id: number
  name: string
  status: string
  last_seen: string | null
  created_at: string
}

interface RegisterResult {
  agent: Agent
  api_key: string
  token: string
  command: string
}

const statusColors: Record<string, string> = {
  pending: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  active: 'bg-green-500/10 text-green-400 border-green-500/20',
  revoked: 'bg-red-500/10 text-red-400 border-red-500/20',
}

export default function Agents() {
  const queryClient = useQueryClient()
  const [showModal, setShowModal] = useState(false)
  const [agentName, setAgentName] = useState('')
  const [registerResult, setRegisterResult] = useState<RegisterResult | null>(null)
  const [copied, setCopied] = useState(false)

  const { data: agents = [], isLoading } = useQuery<Agent[]>({
    queryKey: ['agents'],
    queryFn: async () => {
      const res = await api.get('/api/auth/agents')
      return Array.isArray(res.data) ? res.data : []
    },
  })

  const registerAgent = useMutation({
    mutationFn: async (name: string) => {
      const res = await api.post('/api/auth/agents/register', { name })
      return res.data as RegisterResult
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['agents'] })
      setRegisterResult(data)
      setAgentName('')
      toast.success('Agent registered')
    },
    onError: () => toast.error('Failed to register agent'),
  })

  const deleteAgent = useMutation({
    mutationFn: async (id: number) => {
      await api.delete(`/api/auth/agents/${id}`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] })
      toast.success('Agent revoked')
    },
    onError: () => toast.error('Failed to revoke agent'),
  })

  const copyCommand = async () => {
    if (!registerResult) return
    try {
      await navigator.clipboard.writeText(registerResult.command)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      toast.error('Failed to copy')
    }
  }

  const stats = {
    total: agents.length,
    active: agents.filter((a) => a.status === 'active').length,
    pending: agents.filter((a) => a.status === 'pending').length,
    revoked: agents.filter((a) => a.status === 'revoked').length,
  }

  if (isLoading) {
    return <div className="text-gray-500 text-center py-8">Loading agents...</div>
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Agents</h1>
          <p className="text-gray-400 text-sm mt-1">Register and manage remote monitoring agents</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => queryClient.invalidateQueries({ queryKey: ['agents'] })} className="flex items-center gap-2 px-3 py-2 text-gray-400 hover:text-gray-200 border border-gray-700 rounded-lg">
            <FiRefreshCw className="text-sm" />
          </button>
          <button onClick={() => { setRegisterResult(null); setShowModal(true) }} className="flex items-center gap-2 px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium hover:bg-[#00ff88]/80">
            <FiPlus />
            Add Agent
          </button>
        </div>
      </div>

      <div className="grid grid-cols-4 gap-4">
        {[
          { label: 'Total', value: stats.total, icon: FiCpu, color: 'text-[#00ff88]' },
          { label: 'Active', value: stats.active, icon: FiMonitor, color: 'text-green-400' },
          { label: 'Pending', value: stats.pending, icon: FiCpu, color: 'text-yellow-400' },
          { label: 'Revoked', value: stats.revoked, icon: FiCpu, color: 'text-red-400' },
        ].map((s) => (
          <div key={s.label} className="bg-[#050508] border border-gray-800 rounded-lg p-4">
            <div className="flex items-center gap-3">
              <s.icon className={`text-xl ${s.color}`} />
              <div>
                <p className={`text-xl font-bold ${s.color}`}>{s.value}</p>
                <p className="text-gray-500 text-sm">{s.label}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="bg-[#050508] border border-gray-800 rounded-lg overflow-hidden">
        <table className="w-full">
          <thead className="bg-[#00ff88]/5 border-b border-gray-800">
            <tr>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Name</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Status</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Last Seen</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Created</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800/50">
            {agents.length === 0 ? (
              <tr>
                <td colSpan={5} className="p-8 text-center text-gray-500">
                  No agents registered. Click "Add Agent" to register your first machine.
                </td>
              </tr>
            ) : (
              agents.map((agent) => (
                <tr key={agent.id} className="hover:bg-[#00ff88]/5">
                  <td className="p-4">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-full bg-[#00ff88]/10 flex items-center justify-center">
                        <FiCpu className="text-[#00ff88] text-sm" />
                      </div>
                      <span className="text-gray-200 font-medium">{agent.name}</span>
                    </div>
                  </td>
                  <td className="p-4">
                    <span className={`px-3 py-1 rounded-full text-xs border capitalize ${statusColors[agent.status] || 'bg-gray-500/10 text-gray-400'}`}>
                      {agent.status}
                    </span>
                  </td>
                  <td className="p-4 text-gray-400 text-sm">{agent.last_seen ? new Date(agent.last_seen).toLocaleString() : '—'}</td>
                  <td className="p-4 text-gray-400 text-sm">{agent.created_at ? new Date(agent.created_at).toLocaleDateString() : '—'}</td>
                  <td className="p-4">
                    {agent.status !== 'revoked' && (
                      <button onClick={() => { if (confirm(`Revoke agent "${agent.name}"?`)) deleteAgent.mutate(agent.id) }} className="p-2 text-gray-400 hover:text-red-400 hover:bg-red-500/10 rounded" title="Revoke">
                        <FiTrash2 />
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {showModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => { setShowModal(false); setRegisterResult(null) }}>
          <div className="bg-[#050508] border border-[#00ff88]/10 rounded-lg w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
            {!registerResult ? (
              <>
                <div className="p-6 border-b border-gray-800">
                  <h2 className="text-xl font-bold text-gray-100">Register New Agent</h2>
                </div>
                <form onSubmit={(e) => { e.preventDefault(); registerAgent.mutate(agentName) }} className="p-6 space-y-4">
                  <div>
                    <label className="block text-gray-400 text-sm mb-1.5">Agent Name</label>
                    <input
                      type="text"
                      value={agentName}
                      onChange={(e) => setAgentName(e.target.value)}
                      required
                      className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50"
                      placeholder="e.g. webserver-prod-01"
                    />
                    <p className="text-gray-500 text-xs mt-1">Use a descriptive name that identifies this machine.</p>
                  </div>
                  <div className="flex justify-end gap-3 pt-2">
                    <button type="button" onClick={() => { setShowModal(false); setRegisterResult(null) }} className="px-4 py-2 text-gray-400 hover:text-gray-200">Cancel</button>
                    <button type="submit" disabled={registerAgent.isPending || !agentName.trim()} className="px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium disabled:opacity-50 hover:bg-[#00ff88]/80">
                      {registerAgent.isPending ? 'Registering...' : 'Register'}
                    </button>
                  </div>
                </form>
              </>
            ) : (
              <>
                <div className="p-6 border-b border-gray-800">
                  <h2 className="text-xl font-bold text-gray-100">Agent Registered</h2>
                  <p className="text-gray-400 text-sm mt-1">Run this command on the remote machine:</p>
                </div>
                <div className="p-6 space-y-4">
                  <div className="bg-[#0a0a0f] border border-gray-700 rounded-lg p-4">
                    <code className="text-sm text-gray-300 break-all">{registerResult.command}</code>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={copyCommand} className="flex items-center gap-2 px-4 py-2 bg-[#00ff88]/10 text-[#00ff88] rounded-lg hover:bg-[#00ff88]/20">
                      {copied ? <FiCheck /> : <FiCopy />}
                      {copied ? 'Copied!' : 'Copy Command'}
                    </button>
                  </div>
                  <div className="bg-yellow-500/10 border border-yellow-500/20 rounded-lg p-3 text-sm text-yellow-400">
                    <p className="font-medium">Important:</p>
                    <ul className="list-disc list-inside mt-1 space-y-1 text-yellow-400/80">
                      <li>The machine must be able to reach <code className="bg-black/30 px-1 rounded">http://192.168.1.30:8080</code></li>
                      <li>Pipx and Python 3.10+ are required on the target machine</li>
                      <li>After installation, the agent starts automatically as a systemd service</li>
                      <li>Logs appear in the SIEM under source "{registerResult.agent.name}"</li>
                    </ul>
                  </div>
                  <div className="flex justify-end pt-2">
                    <button onClick={() => { setShowModal(false); setRegisterResult(null) }} className="px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium hover:bg-[#00ff88]/80">
                      Done
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
