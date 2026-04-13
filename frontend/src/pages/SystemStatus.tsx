import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiServer, FiDatabase, FiGlobe, FiCheckCircle, FiXCircle, FiAlertTriangle } from 'react-icons/fi'
import api from '../lib/api'

interface ServiceStatus {
  name: string
  status: 'healthy' | 'degraded' | 'down'
  uptime: string
  responseTime: string
  lastCheck: string
}

export default function SystemStatus() {
  const { data: services } = useQuery<ServiceStatus[]>({
    queryKey: ['system-status'],
    queryFn: async () => {
      await api.get('/api/orchestrator/stats')
      // Mock data for now - would come from actual API
      return [
        { name: 'Auth Service', status: 'healthy', uptime: '99.9%', responseTime: '45ms', lastCheck: 'Just now' },
        { name: 'SIEM', status: 'healthy', uptime: '99.8%', responseTime: '120ms', lastCheck: 'Just now' },
        { name: 'Network Monitor', status: 'healthy', uptime: '99.9%', responseTime: '38ms', lastCheck: 'Just now' },
        { name: 'Incident Response', status: 'healthy', uptime: '100%', responseTime: '52ms', lastCheck: 'Just now' },
        { name: 'Vulnerability Scanner', status: 'degraded', uptime: '98.5%', responseTime: '850ms', lastCheck: 'Just now' },
        { name: 'Threat Intel', status: 'healthy', uptime: '99.7%', responseTime: '78ms', lastCheck: 'Just now' },
        { name: 'Database (PostgreSQL)', status: 'healthy', uptime: '99.99%', responseTime: '12ms', lastCheck: 'Just now' },
        { name: 'Time-series DB', status: 'healthy', uptime: '99.95%', responseTime: '18ms', lastCheck: 'Just now' },
        { name: 'Redis Cache', status: 'healthy', uptime: '100%', responseTime: '2ms', lastCheck: 'Just now' },
        { name: 'Traefik Gateway', status: 'healthy', uptime: '100%', responseTime: '5ms', lastCheck: 'Just now' },
      ]
    },
    refetchInterval: 30000,
  })

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'healthy': return <FiCheckCircle className="text-cyber-primary" />
      case 'degraded': return <FiAlertTriangle className="text-cyber-warning" />
      case 'down': return <FiXCircle className="text-cyber-danger" />
    }
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'healthy': return 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/20'
      case 'degraded': return 'bg-cyber-warning/10 text-cyber-warning border-cyber-warning/20'
      case 'down': return 'bg-cyber-danger/10 text-cyber-danger border-cyber-danger/20'
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-100">System Status</h1>
        <p className="text-gray-400 text-sm mt-1">Monitor platform services and infrastructure health</p>
      </div>

      {/* Overall Status */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiActivity className="text-cyber-primary text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-primary">10</p>
              <p className="text-gray-400 text-sm">Total Services</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiCheckCircle className="text-cyber-primary text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-primary">9</p>
              <p className="text-gray-400 text-sm">Healthy</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-warning/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-warning/20 flex items-center justify-center">
              <FiAlertTriangle className="text-cyber-warning text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-warning">1</p>
              <p className="text-gray-400 text-sm">Degraded</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-danger/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-danger/20 flex items-center justify-center">
              <FiXCircle className="text-cyber-danger text-xl" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-danger">0</p>
              <p className="text-gray-400 text-sm">Down</p>
            </div>
          </div>
        </div>
      </div>

      {/* Service List */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10">
        <div className="p-4 border-b border-cyber-primary/10">
          <h2 className="text-lg font-semibold text-gray-200">Services</h2>
        </div>
        <div className="divide-y divide-cyber-primary/10">
          {services?.map((service) => (
            <div key={service.name} className="p-4 flex items-center justify-between hover:bg-cyber-primary/5">
              <div className="flex items-center gap-4">
                {service.name.includes('Database') ? (
                  <FiDatabase className="text-cyber-secondary text-xl" />
                ) : service.name.includes('Gateway') || service.name.includes('Network') ? (
                  <FiGlobe className="text-cyber-secondary text-xl" />
                ) : (
                  <FiServer className="text-cyber-secondary text-xl" />
                )}
                <div>
                  <p className="font-medium text-gray-200">{service.name}</p>
                  <p className="text-sm text-gray-500">Last check: {service.lastCheck}</p>
                </div>
              </div>
              <div className="flex items-center gap-6">
                <div className="text-right">
                  <p className="text-sm text-gray-400">Uptime</p>
                  <p className="text-gray-200">{service.uptime}</p>
                </div>
                <div className="text-right">
                  <p className="text-sm text-gray-400">Response</p>
                  <p className="text-gray-200">{service.responseTime}</p>
                </div>
                <span className={`px-3 py-1 rounded-full text-sm border ${getStatusColor(service.status)}`}>
                  {getStatusIcon(service.status)}
                  <span className="ml-2 capitalize">{service.status}</span>
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}