import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiFolder, FiShield, FiClock, FiCheckCircle, FiAlertCircle, FiSearch, FiDownload, FiPlay } from 'react-icons/fi'
import axios from 'axios'

const FORENSICS_BASE = import.meta.env.VITE_FORENSICS_URL || '/api/forensics'

const api = axios.create({ baseURL: FORENSICS_BASE })
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

export default function Forensics() {
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<'evidence' | 'collections' | 'checklists'>('evidence')

  const { data: evidence } = useQuery({
    queryKey: ['evidence'],
    queryFn: () => api.get('/api/v1/evidence').then(r => r.data),
  })

  const { data: collections } = useQuery({
    queryKey: ['collections'],
    queryFn: () => api.get('/api/v1/collections').then(r => r.data),
  })

  const { data: checklists } = useQuery({
    queryKey: ['checklists'],
    queryFn: () => api.get('/api/v1/checklists').then(r => r.data),
  })

  const executeCollection = useMutation({
    mutationFn: (id: number) => api.post(`/api/v1/collections/${id}/execute`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['collections'] }),
  })

  const [newCollection, setNewCollection] = useState({ case_id: '', target_host: '', evidence_types: ['memory_dump', 'system_logs', 'process_list', 'network_connections'] })

  const createCollection = useMutation({
    mutationFn: () => api.post('/api/v1/collections', newCollection),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['collections'] })
      setNewCollection({ case_id: '', target_host: '', evidence_types: ['memory_dump', 'system_logs', 'process_list', 'network_connections'] })
    },
  })

  const tabClasses = (tab: string) =>
    `px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
      activeTab === tab ? 'bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/30' : 'text-gray-400 hover:text-cyber-primary hover:bg-cyber-primary/5'
    }`

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <FiFolder className="text-cyber-primary" /> Forensics
          </h1>
          <p className="text-gray-400 mt-1">Forensic evidence collection, chain of custody, and incident response checklists</p>
        </div>
      </div>

      <div className="flex gap-2 border-b border-cyber-primary/20 pb-3">
        {(['evidence', 'collections', 'checklists'] as const).map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)} className={tabClasses(tab)}>
            {tab === 'evidence' && <FiSearch className="inline mr-1" />}
            {tab === 'collections' && <FiDownload className="inline mr-1" />}
            {tab === 'checklists' && <FiCheckCircle className="inline mr-1" />}
            {tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {activeTab === 'evidence' && (
        <div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {evidence?.map((item: { id: string; item_id: string; status: string; evidence_type: string; description: string; source_host: string; hash_sha256?: string }) => (
              <div key={item.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-mono text-gray-500">{item.item_id}</span>
                  <span className={`px-2 py-0.5 rounded text-xs ${
                    item.status === 'collected' ? 'bg-green-500/20 text-green-400' : 'bg-yellow-500/20 text-yellow-400'
                  }`}>{item.status}</span>
                </div>
                <h3 className="text-white font-medium text-sm">{item.evidence_type}</h3>
                <p className="text-gray-400 text-xs mt-1">{item.description}</p>
                <div className="mt-2 text-xs text-gray-500">
                  <div>Host: {item.source_host}</div>
                  <div>SHA256: {item.hash_sha256?.slice(0, 16)}...</div>
                </div>
              </div>
            ))}
          </div>
          {evidence?.length === 0 && <p className="text-gray-500">No evidence collected yet.</p>}
        </div>
      )}

      {activeTab === 'collections' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-4">
            <h2 className="text-lg font-semibold text-white">Collection Tasks</h2>
            {collections?.map((task: { id: number; target_host: string; case_id: string; status: string; evidence_types: string[] }) => (
              <div key={task.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-white font-medium">{task.target_host}</h3>
                    <p className="text-gray-400 text-sm">Case: {task.case_id}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-1 rounded text-xs ${
                      task.status === 'completed' ? 'bg-green-500/20 text-green-400' :
                      task.status === 'running' ? 'bg-blue-500/20 text-blue-400' :
                      'bg-gray-500/20 text-gray-400'
                    }`}>{task.status}</span>
                    {task.status === 'pending' && (
                      <button onClick={() => executeCollection.mutate(task.id)}
                        className="text-cyber-primary hover:text-cyber-primary/80 text-sm">
                        <FiPlay className="inline" /> Execute
                      </button>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap gap-1 mt-2">
                  {task.evidence_types?.map((t: string) => (
                    <span key={t} className="text-xs bg-cyber-primary/10 text-cyber-primary px-1.5 py-0.5 rounded">{t}</span>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
            <h2 className="text-lg font-semibold text-white mb-4">New Collection</h2>
            <div className="space-y-3">
              <input type="text" placeholder="Case ID" value={newCollection.case_id}
                onChange={e => setNewCollection({ ...newCollection, case_id: e.target.value })}
                className="w-full bg-cyber-dark border border-cyber-primary/20 rounded px-3 py-2 text-white text-sm" />
              <input type="text" placeholder="Target Host" value={newCollection.target_host}
                onChange={e => setNewCollection({ ...newCollection, target_host: e.target.value })}
                className="w-full bg-cyber-dark border border-cyber-primary/20 rounded px-3 py-2 text-white text-sm" />
              <button onClick={() => createCollection.mutate()}
                disabled={!newCollection.case_id || !newCollection.target_host || createCollection.isPending}
                className="w-full bg-cyber-primary/20 text-cyber-primary border border-cyber-primary/30 rounded px-4 py-2 hover:bg-cyber-primary/30 transition-colors text-sm">
                Create Collection Task
              </button>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'checklists' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {checklists?.map((cl: { id: string; name: string; severity: string; description: string; steps: { title: string }[] }) => (
            <div key={cl.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-white font-medium">{cl.name}</h3>
                <span className={`px-2 py-0.5 rounded text-xs ${
                  cl.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                  cl.severity === 'high' ? 'bg-orange-500/20 text-orange-400' :
                  'bg-yellow-500/20 text-yellow-400'
                }`}>{cl.severity}</span>
              </div>
              <p className="text-gray-400 text-xs mb-2">{cl.description}</p>
              <div className="space-y-1">
                {cl.steps?.map((step: { title: string }, i: number) => (
                  <div key={i} className="flex items-start gap-2 text-xs">
                    <FiCheckCircle className="text-gray-600 mt-0.5" />
                    <span className="text-gray-400">{step.title}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
