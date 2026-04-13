import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiCpu, FiHardDrive, FiActivity, FiPlay, FiPause, FiRefreshCw, FiBox } from 'react-icons/fi'
import { toast } from 'react-hot-toast'
import api from '../lib/api'
import { Container, ContainerListResponse, ContainerCreate } from '../types/api'

const containerTypeOptions = ['Application', 'Database', 'Monitoring', 'Security', 'Network', 'Custom']

const statusColors = {
  running: 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/20',
  stopped: 'bg-cyber-danger/10 text-cyber-danger border-cyber-danger/20',
  paused: 'bg-cyber-warning/10 text-cyber-warning border-cyber-warning/20',
  restarting: 'bg-cyber-secondary/10 text-cyber-secondary border-cyber-secondary/20',
}

export default function Containers() {
  const [searchTerm, setSearchTerm] = useState('')
  const [filterStatus, setFilterStatus] = useState('all')
  const [selectedContainer, setSelectedContainer] = useState<Container | null>(null)
  const [showAddModal, setShowAddModal] = useState(false)
  const queryClient = useQueryClient()

  // Fetch containers from API
  const { data: containerData, isLoading } = useQuery<ContainerListResponse>({
    queryKey: ['containers'],
    queryFn: async () => {
      const res = await api.get('/api/container/containers')
      return res.data
    },
    refetchInterval: 30000,
  })

  // Fetch container stats (enabled when container selected)
  const { data: _containerStats } = useQuery({
    queryKey: ['container-stats', selectedContainer?.id],
    queryFn: async () => {
      if (!selectedContainer?.id) return null
      const res = await api.get(`/api/container/containers/${selectedContainer.id}/stats`)
      return res.data
    },
    enabled: !!selectedContainer?.id,
  })

  // Start container mutation
  const startMutation = useMutation({
    mutationFn: async (containerId: string) => {
      await api.post(`/api/container/containers/${containerId}/start`)
    },
    onSuccess: () => {
      toast.success('Container started')
      queryClient.invalidateQueries({ queryKey: ['containers'] })
    },
    onError: () => {
      toast.error('Failed to start container')
    }
  })

  // Stop container mutation
  const stopMutation = useMutation({
    mutationFn: async (containerId: string) => {
      await api.post(`/api/container/containers/${containerId}/stop`)
    },
    onSuccess: () => {
      toast.success('Container stopped')
      queryClient.invalidateQueries({ queryKey: ['containers'] })
    },
    onError: () => {
      toast.error('Failed to stop container')
    }
  })

  // Add container mutation
  const addContainerMutation = useMutation({
    mutationFn: async (data: ContainerCreate) => {
      await api.post('/api/container/containers', data)
    },
    onSuccess: () => {
      toast.success('Container added')
      queryClient.invalidateQueries({ queryKey: ['containers'] })
      setShowAddModal(false)
    },
    onError: () => {
      toast.error('Failed to add container')
    }
  })

  const containers = containerData?.containers || []
  
  const filteredContainers = containers.filter(container => {
    const matchesSearch = container.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      container.image.toLowerCase().includes(searchTerm.toLowerCase())
    const matchesStatus = filterStatus === 'all' || container.status === filterStatus
    return matchesSearch && matchesStatus
  })

  const stats = {
    total: containerData?.total || 0,
    running: containerData?.running || 0,
    stopped: containerData?.stopped || 0,
    paused: containerData?.paused || 0,
  }

  const handleAction = (action: string, containerId: string) => {
    switch (action) {
      case 'start':
        startMutation.mutate(containerId)
        break
      case 'stop':
        stopMutation.mutate(containerId)
        break
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Containers</h1>
          <p className="text-gray-400 text-sm mt-1">Monitor and manage Docker containers</p>
        </div>
        <button
          onClick={() => setShowAddModal(true)}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
        >
          <FiBox className="text-lg" />
          Add Container
        </button>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiBox className="text-cyber-primary text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">{stats.total}</p>
              <p className="text-gray-400 text-sm">Total Containers</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiPlay className="text-cyber-primary text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-primary">{stats.running}</p>
              <p className="text-gray-400 text-sm">Running</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-warning/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-warning/20 flex items-center justify-center">
              <FiPause className="text-cyber-warning text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-warning">{stats.paused}</p>
              <p className="text-gray-400 text-sm">Paused</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-danger/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-danger/20 flex items-center justify-center">
              <FiPause className="text-cyber-danger text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-danger">{stats.stopped}</p>
              <p className="text-gray-400 text-sm">Stopped</p>
            </div>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex items-center gap-4 bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <div className="flex items-center gap-2">
          <FiBox className="text-gray-400" />
          <input
            type="text"
            placeholder="Search containers..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="bg-cyber-dark border border-cyber-primary/20 rounded-lg px-3 py-2 text-sm text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary w-64"
          />
        </div>
        <select
          value={filterStatus}
          onChange={(e) => setFilterStatus(e.target.value)}
          className="bg-cyber-dark border border-cyber-primary/20 rounded-lg px-3 py-2 text-sm text-gray-300 focus:outline-none focus:border-cyber-primary"
        >
          <option value="all">All Status</option>
          <option value="running">Running</option>
          <option value="stopped">Stopped</option>
          <option value="paused">Paused</option>
        </select>
        <div className="text-sm text-gray-400 ml-auto">
          {isLoading ? 'Loading...' : `Showing ${filteredContainers.length} containers`}
        </div>
      </div>

      {/* Container List */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="bg-cyber-primary/5 border-b border-cyber-primary/10">
              <tr>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Name</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Image</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Status</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Ports</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">CPU</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Memory</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Network</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-primary/10">
              {isLoading ? (
                <tr>
                  <td colSpan={8} className="p-8 text-center text-gray-400">Loading containers...</td>
                </tr>
              ) : filteredContainers.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-8 text-center text-gray-400">No containers found</td>
                </tr>
              ) : (
                filteredContainers.map((container) => (
                  <tr 
                    key={container.id} 
                    className="hover:bg-cyber-primary/5 cursor-pointer"
                    onClick={() => setSelectedContainer(container)}
                  >
                    <td className="p-4">
                      <div className="flex items-center gap-3">
                        <FiBox className="text-cyber-primary" />
                        <span className="text-gray-200 font-medium">{container.name}</span>
                      </div>
                    </td>
                    <td className="p-4 text-gray-400 font-mono text-sm">{container.image}</td>
                    <td className="p-4">
                      <span className={`px-3 py-1 rounded-full text-xs capitalize border ${statusColors[container.status as keyof typeof statusColors] || statusColors.stopped}`}>
                        {container.status}
                      </span>
                    </td>
                    <td className="p-4 text-gray-400 font-mono text-sm">{container.ports}</td>
                    <td className="p-4 text-gray-300">{container.cpu}</td>
                    <td className="p-4 text-gray-300">{container.memory}</td>
                    <td className="p-4 text-gray-300">{container.network}</td>
                    <td className="p-4">
                      <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                        {container.status !== 'running' && (
                          <button 
                            onClick={() => handleAction('start', container.id)}
                            className="p-2 text-gray-400 hover:text-cyber-primary hover:bg-cyber-primary/10 rounded"
                            disabled={startMutation.isPending}
                          >
                            <FiPlay className="text-lg" />
                          </button>
                        )}
                        {container.status === 'running' && (
                          <button 
                            onClick={() => handleAction('stop', container.id)}
                            className="p-2 text-gray-400 hover:text-cyber-warning hover:bg-cyber-warning/10 rounded"
                            disabled={stopMutation.isPending}
                          >
                            <FiPause className="text-lg" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Container Detail Modal */}
      {selectedContainer && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setSelectedContainer(null)}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-2xl max-h-[80vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-cyber-primary/10 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <FiBox className="text-2xl text-cyber-primary" />
                <div>
                  <h2 className="text-xl font-bold text-gray-100">{selectedContainer.name}</h2>
                  <p className="text-gray-400 text-sm">{selectedContainer.image}</p>
                </div>
              </div>
              <span className={`px-3 py-1 rounded-full text-sm capitalize border ${statusColors[selectedContainer.status as keyof typeof statusColors] || statusColors.stopped}`}>
                {selectedContainer.status}
              </span>
            </div>
            
            <div className="p-6 space-y-6">
              {/* Resource Usage */}
              <div>
                <h3 className="text-lg font-semibold text-gray-200 mb-4">Resource Usage</h3>
                <div className="grid grid-cols-3 gap-4">
                  <div className="bg-cyber-dark p-4 rounded-lg">
                    <div className="flex items-center gap-2 mb-2">
                      <FiCpu className="text-cyber-primary" />
                      <span className="text-gray-400 text-sm">CPU</span>
                    </div>
                    <p className="text-2xl font-bold text-gray-100">{selectedContainer.cpu}</p>
                  </div>
                  <div className="bg-cyber-dark p-4 rounded-lg">
                    <div className="flex items-center gap-2 mb-2">
                      <FiHardDrive className="text-cyber-secondary" />
                      <span className="text-gray-400 text-sm">Memory</span>
                    </div>
                    <p className="text-2xl font-bold text-gray-100">{selectedContainer.memory}</p>
                  </div>
                  <div className="bg-cyber-dark p-4 rounded-lg">
                    <div className="flex items-center gap-2 mb-2">
                      <FiActivity className="text-cyber-warning" />
                      <span className="text-gray-400 text-sm">Network</span>
                    </div>
                    <p className="text-2xl font-bold text-gray-100">{selectedContainer.network}</p>
                  </div>
                </div>
              </div>

              {/* Container Info */}
              <div>
                <h3 className="text-lg font-semibold text-gray-200 mb-4">Details</h3>
                <div className="space-y-3">
                  <div className="flex justify-between">
                    <span className="text-gray-400">Container ID</span>
                    <span className="text-gray-200 font-mono text-sm">{selectedContainer.id}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Image</span>
                    <span className="text-gray-200 font-mono text-sm">{selectedContainer.image}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Ports</span>
                    <span className="text-gray-200 font-mono text-sm">{selectedContainer.ports}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-400">Created</span>
                    <span className="text-gray-200">{selectedContainer.created}</span>
                  </div>
                </div>
              </div>

              {/* Quick Actions */}
              <div>
                <h3 className="text-lg font-semibold text-gray-200 mb-4">Quick Actions</h3>
                <div className="flex gap-3">
                  {selectedContainer.status !== 'running' && (
                    <button 
                      onClick={() => { handleAction('start', selectedContainer.id); setSelectedContainer(null); }}
                      className="flex items-center gap-2 px-4 py-2 bg-cyber-primary/10 text-cyber-primary rounded-lg hover:bg-cyber-primary/20"
                    >
                      <FiPlay className="text-lg" />
                      Start
                    </button>
                  )}
                  {selectedContainer.status === 'running' && (
                    <button 
                      onClick={() => { handleAction('stop', selectedContainer.id); setSelectedContainer(null); }}
                      className="flex items-center gap-2 px-4 py-2 bg-cyber-warning/10 text-cyber-warning rounded-lg hover:bg-cyber-warning/20"
                    >
                      <FiPause className="text-lg" />
                      Stop
                    </button>
                  )}
                  <button className="flex items-center gap-2 px-4 py-2 bg-cyber-secondary/10 text-cyber-secondary rounded-lg hover:bg-cyber-secondary/20">
                    <FiRefreshCw className="text-lg" />
                    Restart
                  </button>
                </div>
              </div>
            </div>

            <div className="p-4 border-t border-cyber-primary/10 flex justify-end">
              <button
                onClick={() => setSelectedContainer(null)}
                className="px-4 py-2 text-gray-400 hover:text-gray-200"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Add Container Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setShowAddModal(false)}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-cyber-primary/10">
              <h2 className="text-xl font-bold text-gray-100">Add Container</h2>
              <p className="text-gray-400 text-sm">Add a new container to monitoring</p>
            </div>
            
            <form onSubmit={(e) => {
              e.preventDefault()
              const form = e.target as HTMLFormElement
              const data: ContainerCreate = {
                name: (form.elements.namedItem('name') as HTMLInputElement).value,
                image: (form.elements.namedItem('image') as HTMLInputElement).value,
                container_type: (form.elements.namedItem('type') as HTMLSelectElement).value,
                ports: (form.elements.namedItem('ports') as HTMLInputElement).value,
              }
              addContainerMutation.mutate(data)
            }}>
              <div className="p-6 space-y-4">
                <div>
                  <label className="block text-gray-400 text-sm mb-2">Container Name</label>
                  <input
                    name="name"
                    type="text"
                    placeholder="my-app-container"
                    required
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
                  />
                </div>
                <div>
                  <label className="block text-gray-400 text-sm mb-2">Image</label>
                  <input
                    name="image"
                    type="text"
                    placeholder="nginx:latest or custom-image:tag"
                    required
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
                  />
                </div>
                <div>
                  <label className="block text-gray-400 text-sm mb-2">Container Type</label>
                  <select 
                    name="type"
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary"
                  >
                    {containerTypeOptions.map(type => (
                      <option key={type} value={type}>{type}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-gray-400 text-sm mb-2">Ports (comma separated)</label>
                  <input
                    name="ports"
                    type="text"
                    placeholder="8080, 443"
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
                  />
                </div>
              </div>

              <div className="p-4 border-t border-cyber-primary/10 flex justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="px-4 py-2 text-gray-400 hover:text-gray-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
                >
                  Add Container
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}