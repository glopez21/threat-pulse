import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiTarget, FiShield, FiSearch, FiPlay, FiStopCircle, FiList, FiGrid, FiExternalLink } from 'react-icons/fi'
import axios from 'axios'

const HUNTING_BASE = import.meta.env.VITE_HUNTING_URL || '/api/hunting'

const api = axios.create({ baseURL: HUNTING_BASE })
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

export default function Hunting() {
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<'hunts' | 'sigma' | 'yara' | 'mitre'>('hunts')

  const { data: hunts } = useQuery({
    queryKey: ['hunts'],
    queryFn: () => api.get('/api/v1/hunts').then(r => r.data),
  })

  const { data: sigmaRules } = useQuery({
    queryKey: ['sigma-rules'],
    queryFn: () => api.get('/api/v1/rules/sigma').then(r => r.data),
  })

  const { data: yaraRules } = useQuery({
    queryKey: ['yara-rules'],
    queryFn: () => api.get('/api/v1/rules/yara').then(r => r.data),
  })

  const { data: mitreMatrix } = useQuery({
    queryKey: ['mitre-matrix'],
    queryFn: () => api.get('/api/v1/mitre/matrix').then(r => r.data),
  })

  const createHunt = useMutation({
    mutationFn: (data: { name: string; description: string; hunt_type: string }) => api.post('/api/v1/hunts', data),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['hunts'] }),
  })

  const [newHunt, setNewHunt] = useState({ name: '', description: '', hunt_type: 'sigma' })

  const handleCreateHunt = () => {
    if (!newHunt.name) return
    createHunt.mutate(newHunt)
    setNewHunt({ name: '', description: '', hunt_type: 'sigma' })
  }

  const tabClasses = (tab: string) =>
    `px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
      activeTab === tab ? 'bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/30' : 'text-gray-400 hover:text-cyber-primary hover:bg-cyber-primary/5'
    }`

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <FiTarget className="text-cyber-primary" /> Threat Hunting
          </h1>
          <p className="text-gray-400 mt-1">Proactive threat hunting with Sigma rules, YARA matching, and MITRE ATT&CK mapping</p>
        </div>
      </div>

      <div className="flex gap-2 border-b border-cyber-primary/20 pb-3">
        {(['hunts', 'sigma', 'yara', 'mitre'] as const).map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)} className={tabClasses(tab)}>
            {tab === 'hunts' && <FiPlay className="inline mr-1" />}
            {tab === 'sigma' && <FiList className="inline mr-1" />}
            {tab === 'yara' && <FiShield className="inline mr-1" />}
            {tab === 'mitre' && <FiGrid className="inline mr-1" />}
            {tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {activeTab === 'hunts' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-4">
            <h2 className="text-lg font-semibold text-white">Hunt Sessions</h2>
            {hunts?.length === 0 && <p className="text-gray-500">No hunt sessions yet.</p>}
            {hunts?.map((hunt: { id: number; name: string; description: string; status: string; hunt_type: string; started_at?: string }) => (
              <div key={hunt.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-white font-medium">{hunt.name}</h3>
                    <p className="text-gray-400 text-sm">{hunt.description}</p>
                  </div>
                  <span className={`px-2 py-1 rounded text-xs ${
                    hunt.status === 'running' ? 'bg-green-500/20 text-green-400' :
                    hunt.status === 'completed' ? 'bg-blue-500/20 text-blue-400' :
                    'bg-gray-500/20 text-gray-400'
                  }`}>{hunt.status}</span>
                </div>
                <div className="flex gap-4 mt-2 text-xs text-gray-500">
                  <span>Type: {hunt.hunt_type}</span>
                  <span>Started: {hunt.started_at ? new Date(hunt.started_at).toLocaleString() : '-'}</span>
                </div>
              </div>
            ))}
          </div>
          <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
            <h2 className="text-lg font-semibold text-white mb-4">New Hunt</h2>
            <div className="space-y-3">
              <input type="text" placeholder="Hunt name" value={newHunt.name}
                onChange={e => setNewHunt({ ...newHunt, name: e.target.value })}
                className="w-full bg-cyber-dark border border-cyber-primary/20 rounded px-3 py-2 text-white text-sm focus:outline-none focus:border-cyber-primary" />
              <input type="text" placeholder="Description" value={newHunt.description}
                onChange={e => setNewHunt({ ...newHunt, description: e.target.value })}
                className="w-full bg-cyber-dark border border-cyber-primary/20 rounded px-3 py-2 text-white text-sm focus:outline-none focus:border-cyber-primary" />
              <select value={newHunt.hunt_type} onChange={e => setNewHunt({ ...newHunt, hunt_type: e.target.value })}
                className="w-full bg-cyber-dark border border-cyber-primary/20 rounded px-3 py-2 text-white text-sm">
                <option value="sigma">Sigma Rule Hunt</option>
                <option value="yara">YARA Rule Hunt</option>
              </select>
              <button onClick={handleCreateHunt} disabled={createHunt.isPending}
                className="w-full bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/30 rounded px-4 py-2 hover:bg-cyber-primary/30 transition-colors text-sm">
                {createHunt.isPending ? 'Creating...' : 'Start Hunt'}
              </button>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'sigma' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">Sigma Rules ({sigmaRules?.length || 0})</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {sigmaRules?.map((rule: { id: string; name: string; severity: string; description: string; mitre_techniques: string[] }) => (
              <div key={rule.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-white font-medium text-sm truncate">{rule.name}</h3>
                  <span className={`px-2 py-0.5 rounded text-xs ${
                    rule.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                    rule.severity === 'high' ? 'bg-orange-500/20 text-orange-400' :
                    'bg-yellow-500/20 text-yellow-400'
                  }`}>{rule.severity}</span>
                </div>
                <p className="text-gray-400 text-xs mb-2 line-clamp-2">{rule.description}</p>
                {rule.mitre_techniques?.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {rule.mitre_techniques.map((t: string) => (
                      <span key={t} className="text-xs bg-cyber-primary/10 text-cyber-primary px-1.5 py-0.5 rounded">{t}</span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'yara' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">YARA Rules ({yaraRules?.length || 0})</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {yaraRules?.map((rule: { id: string; name: string; severity: string; category?: string; description?: string }) => (
              <div key={rule.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-white font-medium text-sm">{rule.name}</h3>
                  <span className={`px-2 py-0.5 rounded text-xs ${
                    rule.severity === 'critical' ? 'bg-red-500/20 text-red-400' : 'bg-yellow-500/20 text-yellow-400'
                  }`}>{rule.severity}</span>
                </div>
                <p className="text-gray-400 text-xs">{rule.category || rule.description}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'mitre' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">MITRE ATT&CK Coverage</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {mitreMatrix?.tactics && Object.entries(mitreMatrix.tactics).map(([tactic, techniques]: [string, unknown]) => (
              <div key={tactic} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <h3 className="text-cyber-primary font-semibold text-sm mb-2">{tactic}</h3>
                <div className="space-y-1">
                  {(techniques as { id: string; name: string }[]).slice(0, 4).map((tech) => (
                    <div key={tech.id} className="flex items-center justify-between text-xs">
                      <span className="text-gray-300">{tech.name}</span>
                      <span className="text-gray-500">{tech.id}</span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
