import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { FiPlay, FiPlus, FiEdit2, FiTrash2, FiRefreshCw, FiZap, FiShield, FiLock, FiMail, FiX } from 'react-icons/fi'
import api from '../lib/api'
import { Playbook, PlaybookStep } from '../types/api'

const quickTemplates = [
  {
    name: 'Malware Incident Response',
    description: 'Automated response to malware detection - isolate, analyze, and remediate',
    icon: FiShield,
    category: 'Incident Response',
    steps: ['Isolate infected host', 'Collect malware sample', 'Scan with AV', 'Block C2 domains', 'Notify security team'],
  },
  {
    name: 'Phishing Email Response',
    description: 'Process incoming phishing reports and quarantine malicious emails',
    icon: FiMail,
    category: 'Email Security',
    steps: ['Analyze headers', 'Extract indicators', 'Block sender domain', 'Quarantine existing emails', 'Notify users'],
  },
  {
    name: 'Brute Force Attack Mitigation',
    description: 'Respond to brute force attempts by blocking IPs and alerting team',
    icon: FiLock,
    category: 'Access Control',
    steps: ['Identify attacking IPs', 'Block in firewall', 'Reset compromised accounts', 'Review logs', 'Update IDS rules'],
  },
  {
    name: 'Data Exfiltration Alert',
    description: 'High-priority response for potential data exfiltration events',
    icon: FiZap,
    category: 'Data Protection',
    steps: ['Verify alert', 'Snapshot network traffic', 'Identify data', 'Escalate to management', 'Preserve evidence'],
  },
]

const emptyForm = { name: '', description: '', trigger_type: 'manual' }

export default function Playbooks() {
  const queryClient = useQueryClient()
  const [showForm, setShowForm] = useState<boolean>(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [form, setForm] = useState({ ...emptyForm })

  const { data: playbooks, isLoading, isError, refetch } = useQuery<Playbook[]>({
    queryKey: ['playbooks'],
    queryFn: async () => {
      const res = await api.get('/api/incidents/playbooks')
      return Array.isArray(res.data) ? res.data : []
    },
  })

  const { data: stepsMap } = useQuery<Record<string, PlaybookStep[]>>({
    queryKey: ['playbook-steps', playbooks?.map((p) => p.id)],
    enabled: !!playbooks && playbooks.length > 0,
    queryFn: async () => {
      const map: Record<string, PlaybookStep[]> = {}
      await Promise.all(
        playbooks!.map(async (p) => {
          try {
            const res = await api.get(`/api/incidents/playbooks/${p.id}/steps`)
            map[p.id] = Array.isArray(res.data) ? res.data : []
          } catch {
            map[p.id] = []
          }
        })
      )
      return map
    },
  })

  const savePlaybook = useMutation({
    mutationFn: async () => {
      const payload = {
        name: form.name,
        description: form.description,
        trigger_type: form.trigger_type,
      }
      if (editingId) {
        await api.put(`/api/incidents/playbooks/${editingId}`, payload)
      } else {
        await api.post('/api/incidents/playbooks', payload)
      }
    },
    onSuccess: () => {
      toast.success(editingId ? 'Playbook updated' : 'Playbook created')
      setShowForm(false)
      setEditingId(null)
      setForm({ ...emptyForm })
      queryClient.invalidateQueries({ queryKey: ['playbooks'] })
    },
    onError: (err: Error) => toast.error(err.message || 'Failed to save playbook'),
  })

  const deletePlaybook = useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/api/incidents/playbooks/${id}`)
    },
    onSuccess: () => {
      toast.success('Playbook deleted')
      queryClient.invalidateQueries({ queryKey: ['playbooks'] })
    },
    onError: (err: Error) => toast.error(err.message || 'Failed to delete playbook'),
  })

  const runPlaybook = useMutation({
    mutationFn: async (id: string) => {
      await api.post(`/api/playbook-executions/${id}/execute`)
    },
    onSuccess: () => toast.success('Playbook execution started'),
    onError: (err: Error) => toast.error(err.message || 'Failed to run playbook'),
  })

  const openNew = () => {
    setEditingId(null)
    setForm({ ...emptyForm })
    setShowForm(true)
  }

  const openEdit = (p: Playbook) => {
    setEditingId(p.id)
    setForm({ name: p.name, description: p.description || '', trigger_type: p.trigger_type })
    setShowForm(true)
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Playbooks</h1>
        <div className="flex gap-2">
          <button
            onClick={() => refetch()}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary"
          >
            <FiRefreshCw />
            <span>Refresh</span>
          </button>
          <button
            onClick={openNew}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
          >
            <FiPlus />
            <span>New Playbook</span>
          </button>
        </div>
      </div>

      {showForm && (
        <div className="bg-cyber-darker p-4 rounded-lg border border-cyber-primary/20">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-gray-200">
              {editingId ? 'Edit Playbook' : 'New Playbook'}
            </h3>
            <button onClick={() => setShowForm(false)} className="text-gray-400 hover:text-gray-200">
              <FiX />
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs text-gray-400 mb-1">Name</label>
              <input
                value={form.name}
                onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
            <div className="md:col-span-1">
              <label className="block text-xs text-gray-400 mb-1">Trigger Type</label>
              <select
                value={form.trigger_type}
                onChange={(e) => setForm((f) => ({ ...f, trigger_type: e.target.value }))}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              >
                <option value="manual">Manual</option>
                <option value="alert">Alert</option>
                <option value="schedule">Schedule</option>
              </select>
            </div>
            <div className="md:col-span-1">
              <label className="block text-xs text-gray-400 mb-1">Description</label>
              <input
                value={form.description}
                onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 mt-3">
            <button
              onClick={() => setShowForm(false)}
              className="px-4 py-2 rounded-lg bg-cyber-dark text-gray-300 hover:bg-cyber-dark/70"
            >
              Cancel
            </button>
            <button
              onClick={() => savePlaybook.mutate()}
              disabled={!form.name || savePlaybook.isPending}
              className="px-4 py-2 rounded-lg bg-cyber-primary text-cyber-dark hover:bg-cyber-primary/80 disabled:opacity-50"
            >
              {savePlaybook.isPending ? 'Saving...' : editingId ? 'Update' : 'Create'}
            </button>
          </div>
        </div>
      )}

      {/* Quick Start Templates */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h2 className="text-lg font-semibold text-gray-200 mb-4">Quick Start Templates</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {quickTemplates.map((template, idx) => (
            <div key={idx} className="flex items-start gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/30 transition-colors">
              <div className="w-10 h-10 rounded-lg bg-cyber-primary/10 flex items-center justify-center">
                <template.icon className="text-cyber-primary text-xl" />
              </div>
              <div className="flex-1">
                <h3 className="font-medium text-gray-200">{template.name}</h3>
                <p className="text-sm text-gray-400 mt-1">{template.description}</p>
                <span className="inline-block mt-2 px-2 py-0.5 rounded text-xs bg-cyber-primary/10 text-cyber-primary">
                  {template.category}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Playbooks List */}
      <div className="space-y-4">
        {isLoading ? (
          <div className="text-center py-8 text-gray-500">Loading...</div>
        ) : isError ? (
          <div className="text-center py-8 text-gray-500">Unable to load playbooks</div>
        ) : !playbooks?.length ? (
          <div className="text-center py-8 text-gray-500">No playbooks found</div>
        ) : (
          playbooks?.map((playbook) => {
            const steps = stepsMap?.[playbook.id] || []
            return (
              <div key={playbook.id} className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
                <div className="flex items-start justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="font-semibold text-gray-200">{playbook.name}</h3>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] border ${
                          playbook.enabled === false
                            ? 'bg-gray-500/10 text-gray-400 border-gray-500/30'
                            : 'bg-green-500/10 text-green-400 border-green-500/30'
                        }`}
                      >
                        {playbook.enabled === false ? 'disabled' : 'enabled'}
                      </span>
                    </div>
                    <p className="text-sm text-gray-400 mt-1">{playbook.description}</p>
                    <div className="flex gap-2 mt-2">
                      <span className={`px-2 py-0.5 rounded text-xs ${
                        playbook.trigger_type === 'manual' ? 'bg-blue-500/10 text-blue-400' :
                        playbook.trigger_type === 'alert' ? 'bg-cyber-warning/10 text-cyber-warning' :
                        'bg-cyber-secondary/10 text-cyber-secondary'
                      }`}>
                        {playbook.trigger_type}
                      </span>
                      {playbook.trigger_conditions && Object.keys(playbook.trigger_conditions).length > 0 && (
                        <span className="px-2 py-0.5 rounded bg-gray-500/10 text-gray-400 text-xs">
                          {JSON.stringify(playbook.trigger_conditions)}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => runPlaybook.mutate(playbook.id)}
                      className="p-2 rounded border border-cyber-primary/20 text-cyber-primary hover:bg-cyber-primary/10"
                      title="Run"
                    >
                      <FiPlay />
                    </button>
                    <button
                      onClick={() => openEdit(playbook)}
                      className="p-2 rounded border border-gray-500/20 text-gray-400 hover:bg-gray-500/10"
                      title="Edit"
                    >
                      <FiEdit2 />
                    </button>
                    <button
                      onClick={() => deletePlaybook.mutate(playbook.id)}
                      className="p-2 rounded border border-cyber-danger/20 text-cyber-danger hover:bg-cyber-danger/10"
                      title="Delete"
                    >
                      <FiTrash2 />
                    </button>
                  </div>
                </div>

                {/* Steps */}
                <div className="mt-4 pt-4 border-t border-cyber-primary/10">
                  <h4 className="text-sm font-medium text-gray-400 mb-2">Steps ({steps.length})</h4>
                  {steps.length === 0 ? (
                    <p className="text-xs text-gray-500">No steps defined</p>
                  ) : (
                    <div className="space-y-2">
                      {steps.map((step, index) => (
                        <div key={step.id} className="flex items-center gap-2 text-sm">
                          <span className="w-6 h-6 rounded-full bg-cyber-primary/10 text-cyber-primary flex items-center justify-center text-xs">
                            {index + 1}
                          </span>
                          <span className="text-gray-300">{step.name}</span>
                          <span className="text-xs text-gray-500">({step.action})</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}
