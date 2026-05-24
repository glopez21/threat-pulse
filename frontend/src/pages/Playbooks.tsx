import { useQuery } from '@tanstack/react-query'
import { FiPlay, FiPlus, FiEdit2, FiTrash2, FiRefreshCw, FiZap, FiShield, FiLock, FiMail } from 'react-icons/fi'
import api from '../lib/api'
import { Playbook } from '../types/api'

const quickTemplates = [
  {
    name: 'Malware Incident Response',
    description: 'Automated response to malware detection - isolate, analyze, and remediate',
    icon: FiShield,
    category: 'Incident Response',
    steps: ['Isolate infected host', 'Collect malware sample', 'Scan with AV', 'Block C2 domains', 'Notify security team']
  },
  {
    name: 'Phishing Email Response',
    description: 'Process incoming phishing reports and quarantine malicious emails',
    icon: FiMail,
    category: 'Email Security',
    steps: ['Analyze headers', 'Extract indicators', 'Block sender domain', 'Quarantine existing emails', 'Notify users']
  },
  {
    name: 'Brute Force Attack Mitigation',
    description: 'Respond to brute force attempts by blocking IPs and alerting team',
    icon: FiLock,
    category: 'Access Control',
    steps: ['Identify attacking IPs', 'Block in firewall', 'Reset compromised accounts', 'Review logs', 'Update IDS rules']
  },
  {
    name: 'Data Exfiltration Alert',
    description: 'High-priority response for potential data exfiltration events',
    icon: FiZap,
    category: 'Data Protection',
    steps: ['Verify alert', 'Snapshot network traffic', 'Identify data', 'Escalate to management', 'Preserve evidence']
  },
]

export default function Playbooks() {
  const { data: playbooks, isLoading, isError, refetch } = useQuery<Playbook[]>({
    queryKey: ['playbooks'],
    queryFn: async () => {
      const res = await api.get('/api/incidents/playbooks')
      return Array.isArray(res.data) ? res.data : []
    },
  })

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
          <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg">
            <FiPlus />
            <span>New Playbook</span>
          </button>
        </div>
      </div>

      {/* Quick Start Templates */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h2 className="text-lg font-semibold text-gray-200 mb-4">Quick Start Templates</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {quickTemplates.map((template, idx) => (
            <div key={idx} className="flex items-start gap-3 p-3 rounded-lg bg-cyber-dark border border-cyber-primary/10 hover:border-cyber-primary/30 cursor-pointer transition-colors">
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
          playbooks?.map((playbook) => (
            <div key={playbook.id} className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-start justify-between">
                <div>
                  <h3 className="font-semibold text-gray-200">{playbook.name}</h3>
                  <p className="text-sm text-gray-400 mt-1">{playbook.description}</p>
                  <div className="flex gap-2 mt-2">
                    <span className={`px-2 py-0.5 rounded text-xs ${
                      playbook.trigger_type === 'manual' ? 'bg-blue-500/10 text-blue-400' :
                      playbook.trigger_type === 'alert' ? 'bg-cyber-warning/10 text-cyber-warning' :
                      'bg-cyber-secondary/10 text-cyber-secondary'
                    }`}>
                      {playbook.trigger_type}
                    </span>
                    {playbook.trigger_condition && (
                      <span className="px-2 py-0.5 rounded bg-gray-500/10 text-gray-400 text-xs">
                        {playbook.trigger_condition}
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex gap-2">
                  <button className="p-2 rounded border border-cyber-primary/20 text-cyber-primary hover:bg-cyber-primary/10">
                    <FiPlay />
                  </button>
                  <button className="p-2 rounded border border-gray-500/20 text-gray-400 hover:bg-gray-500/10">
                    <FiEdit2 />
                  </button>
                  <button className="p-2 rounded border border-cyber-danger/20 text-cyber-danger hover:bg-cyber-danger/10">
                    <FiTrash2 />
                  </button>
                </div>
              </div>
              
              {/* Steps */}
              <div className="mt-4 pt-4 border-t border-cyber-primary/10">
                <h4 className="text-sm font-medium text-gray-400 mb-2">Steps ({playbook.steps.length})</h4>
                <div className="space-y-2">
                  {playbook.steps.map((step, index) => (
                    <div key={step.id} className="flex items-center gap-2 text-sm">
                      <span className="w-6 h-6 rounded-full bg-cyber-primary/10 text-cyber-primary flex items-center justify-center text-xs">
                        {index + 1}
                      </span>
                      <span className="text-gray-300">{step.name}</span>
                      <span className="text-xs text-gray-500">({step.action})</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}