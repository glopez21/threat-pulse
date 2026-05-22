import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiSearch, FiTarget, FiAlertTriangle, FiShield, FiZap, FiChevronRight, FiCrosshair, FiLayers } from 'react-icons/fi'
import api from '../lib/api'

interface NetworkNode {
  id: string
  label: string
  type: 'compromised' | 'at_risk' | 'safe' | 'unknown'
  ip?: string
  risk_score?: number
  x?: number
  y?: number
}

interface NetworkEdge {
  source: string
  target: string
  label: string
  protocol?: string
}

interface BlastRadiusReport {
  entity: string
  depth: number
  compromised_host: {
    hostname: string
    ip: string
    os: string
    first_seen: string
    attack_vector: string
  }
  at_risk_hosts: {
    hostname: string
    ip: string
    risk_score: number
    attack_path: string
  }[]
  data_at_risk: {
    system: string
    data_type: string
    sensitivity: 'low' | 'medium' | 'high' | 'critical'
    size_gb: number
  }[]
  recommended_actions: {
    action: string
    type: 'isolate' | 'block' | 'patch' | 'revoke'
    priority: 'immediate' | 'high' | 'medium'
    description: string
  }[]
  kill_chain: {
    phase: string
    description: string
    completed: boolean
  }[]
}

interface GraphSummary {
  total_nodes: number
  total_edges: number
  compromised: number
  at_risk: number
  safe: number
}

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  'WEB-SERVER-01': { x: 50, y: 20 },
  'DB-PRIMARY': { x: 50, y: 50 },
  'APP-SERVER-01': { x: 25, y: 35 },
  'APP-SERVER-02': { x: 75, y: 35 },
  'WORKSTATION-01': { x: 15, y: 65 },
  'WORKSTATION-02': { x: 35, y: 75 },
  'LAPTOP-15': { x: 65, y: 75 },
  'FILE-SERVER': { x: 50, y: 80 },
  'DC-01': { x: 85, y: 65 },
  'FIREWALL': { x: 50, y: 10 },
}

const NODE_TYPE_COLORS: Record<string, string> = {
  compromised: 'border-red-500 bg-red-500/20 text-red-400',
  at_risk: 'border-orange-500 bg-orange-500/20 text-orange-400',
  safe: 'border-green-500 bg-green-500/20 text-green-400',
  unknown: 'border-gray-500 bg-gray-500/20 text-gray-400',
}

const NODE_TYPE_GLOW: Record<string, string> = {
  compromised: 'shadow-red-500/30',
  at_risk: 'shadow-orange-500/30',
  safe: 'shadow-green-500/30',
  unknown: 'shadow-gray-500/20',
}

const KILL_CHAIN_COLORS: Record<string, string> = {
  Reconnaissance: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  Weaponization: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  Delivery: 'bg-purple-500/20 text-purple-400 border-purple-500/30',
  Exploitation: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  Installation: 'bg-red-500/20 text-red-400 border-red-500/30',
  Command_Control: 'bg-red-600/20 text-red-300 border-red-600/30',
  Actions_Objectives: 'bg-red-800/20 text-red-200 border-red-800/30',
}

const PRIORITY_COLORS: Record<string, string> = {
  immediate: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
}

const FALLBACK_GRAPH: { nodes: NetworkNode[]; edges: NetworkEdge[] } = {
  nodes: [
    { id: 'WEB-SERVER-01', label: 'WEB-SERVER-01', type: 'compromised', ip: '10.0.1.10', risk_score: 95 },
    { id: 'DB-PRIMARY', label: 'DB-PRIMARY', type: 'at_risk', ip: '10.0.1.20', risk_score: 82 },
    { id: 'APP-SERVER-01', label: 'APP-SERVER-01', type: 'at_risk', ip: '10.0.1.11', risk_score: 68 },
    { id: 'APP-SERVER-02', label: 'APP-SERVER-02', type: 'safe', ip: '10.0.1.12', risk_score: 22 },
    { id: 'WORKSTATION-01', label: 'WORKSTATION-01', type: 'safe', ip: '10.0.2.50', risk_score: 15 },
    { id: 'WORKSTATION-02', label: 'WORKSTATION-02', type: 'at_risk', ip: '10.0.2.51', risk_score: 55 },
    { id: 'LAPTOP-15', label: 'LAPTOP-15', type: 'safe', ip: '10.0.2.75', risk_score: 18 },
    { id: 'FILE-SERVER', label: 'FILE-SERVER', type: 'at_risk', ip: '10.0.1.30', risk_score: 70 },
    { id: 'DC-01', label: 'DC-01', type: 'safe', ip: '10.0.1.1', risk_score: 30 },
    { id: 'FIREWALL', label: 'FIREWALL', type: 'safe', ip: '10.0.0.1', risk_score: 10 },
  ],
  edges: [
    { source: 'WEB-SERVER-01', target: 'APP-SERVER-01', label: 'HTTP', protocol: 'TCP/8080' },
    { source: 'WEB-SERVER-01', target: 'APP-SERVER-02', label: 'HTTP', protocol: 'TCP/8080' },
    { source: 'APP-SERVER-01', target: 'DB-PRIMARY', label: 'SQL', protocol: 'TCP/5432' },
    { source: 'APP-SERVER-02', target: 'DB-PRIMARY', label: 'SQL', protocol: 'TCP/5432' },
    { source: 'WEB-SERVER-01', target: 'FILE-SERVER', label: 'SMB', protocol: 'TCP/445' },
    { source: 'WORKSTATION-01', target: 'WEB-SERVER-01', label: 'HTTPS', protocol: 'TCP/443' },
    { source: 'WORKSTATION-02', target: 'DB-PRIMARY', label: 'SQL', protocol: 'TCP/5432' },
    { source: 'LAPTOP-15', target: 'APP-SERVER-01', label: 'HTTPS', protocol: 'TCP/443' },
    { source: 'DC-01', target: 'WORKSTATION-01', label: 'LDAP', protocol: 'TCP/389' },
    { source: 'DC-01', target: 'WORKSTATION-02', label: 'LDAP', protocol: 'TCP/389' },
    { source: 'FIREWALL', target: 'WEB-SERVER-01', label: 'Filter', protocol: 'TCP/443' },
  ],
}

const FALLBACK_BLAST_RADIUS: BlastRadiusReport = {
  entity: 'WEB-SERVER-01',
  depth: 2,
  compromised_host: {
    hostname: 'WEB-SERVER-01',
    ip: '10.0.1.10',
    os: 'Ubuntu 22.04 LTS',
    first_seen: new Date(Date.now() - 86400000).toISOString(),
    attack_vector: 'Apache Struts RCE (CVE-2024-1234)',
  },
  at_risk_hosts: [
    { hostname: 'DB-PRIMARY', ip: '10.0.1.20', risk_score: 82, attack_path: 'WEB-SERVER-01 -> APP-SERVER-01 -> DB-PRIMARY' },
    { hostname: 'APP-SERVER-01', ip: '10.0.1.11', risk_score: 68, attack_path: 'WEB-SERVER-01 -> APP-SERVER-01' },
    { hostname: 'FILE-SERVER', ip: '10.0.1.30', risk_score: 70, attack_path: 'WEB-SERVER-01 -> FILE-SERVER (SMB)' },
    { hostname: 'WORKSTATION-02', ip: '10.0.2.51', risk_score: 55, attack_path: 'WEB-SERVER-01 -> DB-PRIMARY -> WORKSTATION-02' },
  ],
  data_at_risk: [
    { system: 'DB-PRIMARY', data_type: 'Customer PII', sensitivity: 'critical', size_gb: 120 },
    { system: 'DB-PRIMARY', data_type: 'Financial Records', sensitivity: 'critical', size_gb: 45 },
    { system: 'FILE-SERVER', data_type: 'Contracts & Legal', sensitivity: 'high', size_gb: 8 },
    { system: 'FILE-SERVER', data_type: 'Employee Records', sensitivity: 'high', size_gb: 3 },
  ],
  recommended_actions: [
    { action: 'Isolate WEB-SERVER-01', type: 'isolate', priority: 'immediate', description: 'Remove host from network to prevent lateral movement' },
    { action: 'Block TCP/445 outbound', type: 'block', priority: 'immediate', description: 'Block SMB traffic from compromised host' },
    { action: 'Revoke WEB-SERVER-01 credentials', type: 'revoke', priority: 'high', description: 'Revoke all service account credentials' },
    { action: 'Patch Apache Struts', type: 'patch', priority: 'high', description: 'Apply CVE-2024-1234 patch to all web servers' },
    { action: 'Reset DB access tokens', type: 'revoke', priority: 'medium', description: 'Rotate database credentials for APP-SERVER accounts' },
  ],
  kill_chain: [
    { phase: 'Reconnaissance', description: 'Port scan detected from external IP', completed: true },
    { phase: 'Weaponization', description: 'Crafted exploit for Apache Struts', completed: true },
    { phase: 'Delivery', description: 'Malicious payload via HTTP POST', completed: true },
    { phase: 'Exploitation', description: 'RCE on WEB-SERVER-01', completed: true },
    { phase: 'Installation', description: 'Backdoor deployed at /tmp/.hidden', completed: true },
    { phase: 'Command & Control', description: 'C2 beacon to 45.x.x.x:8443', completed: true },
    { phase: 'Actions & Objectives', description: 'Data exfiltration attempt', completed: false },
  ],
}

export default function NetworkGraph() {
  const [searchEntity, setSearchEntity] = useState('WEB-SERVER-01')
  const [blastDepth, setBlastDepth] = useState(2)
  const [graphData] = useState(FALLBACK_GRAPH)
  const [blastData, setBlastData] = useState<BlastRadiusReport | null>(null)
  const [calculating, setCalculating] = useState(false)

  const { data: graphSummary } = useQuery<GraphSummary>({
    queryKey: ['graph-summary'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/graph/summary')
        return res.data
      } catch {
        return null
      }
    },
  })

  const handleBlastRadius = async () => {
    if (!searchEntity.trim()) return
    setCalculating(true)
    try {
      const res = await api.get(`/api/graph/blast-radius?entity=${encodeURIComponent(searchEntity)}&depth=${blastDepth}`)
      setBlastData(res.data)
    } catch {
      setBlastData(FALLBACK_BLAST_RADIUS)
    } finally {
      setCalculating(false)
    }
  }

  const summary = graphSummary || {
    total_nodes: graphData.nodes.length,
    total_edges: graphData.edges.length,
    compromised: graphData.nodes.filter(n => n.type === 'compromised').length,
    at_risk: graphData.nodes.filter(n => n.type === 'at_risk').length,
    safe: graphData.nodes.filter(n => n.type === 'safe').length,
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Network Graph & Blast Radius</h1>
      </div>

      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 flex-1">
          <div className="relative flex-1 max-w-md">
            <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            <input
              type="text"
              value={searchEntity}
              onChange={(e) => setSearchEntity(e.target.value)}
              placeholder="Search entity (IP / hostname)..."
              className="w-full pl-10 pr-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 text-sm placeholder-gray-500 focus:outline-none focus:border-cyber-primary/50"
              onKeyDown={(e) => e.key === 'Enter' && handleBlastRadius()}
            />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-gray-500">Depth:</span>
            <select
              value={blastDepth}
              onChange={(e) => setBlastDepth(Number(e.target.value))}
              className="bg-cyber-dark border border-cyber-primary/20 rounded-lg px-3 py-2 text-gray-200 text-sm focus:outline-none"
            >
              <option value={1}>1 hop</option>
              <option value={2}>2 hops</option>
              <option value={3}>3 hops</option>
              <option value={4}>4 hops</option>
            </select>
          </div>
          <button
            onClick={handleBlastRadius}
            disabled={calculating || !searchEntity.trim()}
            className="flex items-center gap-2 px-4 py-2 bg-red-500/20 text-red-400 border border-red-500/30 rounded-lg hover:bg-red-500/30 disabled:opacity-50 transition-colors text-sm font-medium"
          >
            <FiCrosshair />
            {calculating ? 'Calculating...' : 'Calculate Blast Radius'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-4">
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
            <div className="px-4 py-3 border-b border-cyber-primary/10 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
                <FiLayers className="text-cyber-primary" />
                Attack Graph
              </h3>
              <div className="flex items-center gap-3 text-xs">
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-red-500" /> Compromised</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-orange-500" /> At Risk</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-green-500" /> Safe</span>
              </div>
            </div>

            <div className="relative h-[500px] overflow-hidden">
              <svg className="absolute inset-0 w-full h-full" style={{ zIndex: 0 }}>
                {graphData.edges.map((edge, i) => {
                  const sourcePos = NODE_POSITIONS[edge.source]
                  const targetPos = NODE_POSITIONS[edge.target]
                  if (!sourcePos || !targetPos) return null
                  return (
                    <g key={i}>
                      <line
                        x1={`${sourcePos.x}%`}
                        y1={`${sourcePos.y}%`}
                        x2={`${targetPos.x}%`}
                        y2={`${targetPos.y}%`}
                        stroke="#334155"
                        strokeWidth="1.5"
                        strokeDasharray={
                          blastData && (edge.source === searchEntity || edge.target === searchEntity)
                            ? '6 3'
                            : undefined
                        }
                        opacity={blastData && edge.source === searchEntity ? 1 : 0.5}
                      />
                      {edge.label && (
                        <text
                          x={`${(sourcePos.x + targetPos.x) / 2}%`}
                          y={`${(sourcePos.y + targetPos.y) / 2}%`}
                          textAnchor="middle"
                          fill="#64748b"
                          fontSize="9"
                          dy="-4"
                        >
                          {edge.label}
                        </text>
                      )}
                    </g>
                  )
                })}
              </svg>

              {graphData.nodes.map((node) => {
                const pos = NODE_POSITIONS[node.id]
                if (!pos) return null
                const isCompromised = blastData?.compromised_host.hostname === node.label || node.type === 'compromised'
                const isAtRisk = blastData?.at_risk_hosts.some(h => h.hostname === node.label) || node.type === 'at_risk'
                const type = isCompromised ? 'compromised' : isAtRisk ? 'at_risk' : node.type
                return (
                  <div
                    key={node.id}
                    className={`absolute flex flex-col items-center justify-center w-28 p-2 rounded-lg border-2 shadow-lg cursor-pointer transition-all hover:scale-105 ${NODE_TYPE_COLORS[type]} ${NODE_TYPE_GLOW[type]}`}
                    style={{
                      left: `${pos.x}%`,
                      top: `${pos.y}%`,
                      transform: 'translate(-50%, -50%)',
                      zIndex: 1,
                    }}
                  >
                    <span className="text-[10px] font-bold truncate w-full text-center">{node.label}</span>
                    {node.ip && <span className="text-[8px] font-mono opacity-70">{node.ip}</span>}
                    {node.risk_score !== undefined && (
                      <span className="text-[8px] font-mono mt-0.5">Risk: {node.risk_score}</span>
                    )}
                  </div>
                )
              })}
            </div>
          </div>

          <div className="grid grid-cols-4 gap-3">
            <div className="bg-cyber-darker rounded-lg p-3 border border-cyber-primary/10 text-center">
              <p className="text-xs text-gray-500">Total Nodes</p>
              <p className="text-lg font-semibold text-gray-200">{summary.total_nodes}</p>
            </div>
            <div className="bg-cyber-darker rounded-lg p-3 border border-red-500/20 text-center">
              <p className="text-xs text-red-400">Compromised</p>
              <p className="text-lg font-semibold text-red-400">{summary.compromised}</p>
            </div>
            <div className="bg-cyber-darker rounded-lg p-3 border border-orange-500/20 text-center">
              <p className="text-xs text-orange-400">At Risk</p>
              <p className="text-lg font-semibold text-orange-400">{summary.at_risk}</p>
            </div>
            <div className="bg-cyber-darker rounded-lg p-3 border border-green-500/20 text-center">
              <p className="text-xs text-green-400">Safe</p>
              <p className="text-lg font-semibold text-green-400">{summary.safe}</p>
            </div>
          </div>
        </div>

        <div className="space-y-4">
          {blastData ? (
            <>
              <div className="bg-cyber-darker rounded-lg border border-red-500/30 p-4">
                <div className="flex items-center gap-2 mb-3">
                  <FiAlertTriangle className="text-red-400" />
                  <h3 className="text-sm font-semibold text-red-400">Compromised Host</h3>
                </div>
                <div className="space-y-2 text-xs">
                  <div className="flex justify-between">
                    <span className="text-gray-500">Hostname</span>
                    <span className="text-gray-200 font-mono">{blastData.compromised_host.hostname}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">IP</span>
                    <span className="text-gray-200 font-mono">{blastData.compromised_host.ip}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">OS</span>
                    <span className="text-gray-200">{blastData.compromised_host.os}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">Vector</span>
                    <span className="text-red-400">{blastData.compromised_host.attack_vector}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">First Seen</span>
                    <span className="text-gray-200">{new Date(blastData.compromised_host.first_seen).toLocaleString()}</span>
                  </div>
                </div>
              </div>

              <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
                <h3 className="text-sm font-semibold text-gray-200 mb-3 flex items-center gap-2">
                  <FiTarget className="text-orange-400" />
                  At-Risk Hosts ({blastData.at_risk_hosts.length})
                </h3>
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {blastData.at_risk_hosts.map((host, i) => (
                    <div key={i} className="flex items-center justify-between p-2 bg-cyber-dark rounded text-xs">
                      <div>
                        <div className="text-gray-200 font-mono">{host.hostname}</div>
                        <div className="text-gray-500">{host.ip}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="w-12 h-1.5 bg-gray-700 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${host.risk_score > 70 ? 'bg-red-500' : host.risk_score > 40 ? 'bg-orange-500' : 'bg-yellow-500'}`}
                            style={{ width: `${host.risk_score}%` }}
                          />
                        </div>
                        <span className="text-gray-400 font-mono">{host.risk_score}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
                <h3 className="text-sm font-semibold text-gray-200 mb-3 flex items-center gap-2">
                  <FiShield className="text-purple-400" />
                  Data at Risk
                </h3>
                <div className="space-y-2">
                  {blastData.data_at_risk.map((data, i) => (
                    <div key={i} className="flex items-center justify-between p-2 bg-cyber-dark rounded text-xs">
                      <div>
                        <div className="text-gray-200">{data.data_type}</div>
                        <div className="text-gray-500">{data.system} · {data.size_gb} GB</div>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-xs ${
                        data.sensitivity === 'critical' ? 'bg-red-500/20 text-red-400 border border-red-500/30' :
                        data.sensitivity === 'high' ? 'bg-orange-500/20 text-orange-400 border border-orange-500/30' :
                        data.sensitivity === 'medium' ? 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30' :
                        'bg-green-500/20 text-green-400 border border-green-500/30'
                      }`}>
                        {data.sensitivity}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
                <h3 className="text-sm font-semibold text-gray-200 mb-3 flex items-center gap-2">
                  <FiZap className="text-yellow-400" />
                  Recommended Actions
                </h3>
                <div className="space-y-2">
                  {blastData.recommended_actions.map((action, i) => (
                    <div key={i} className="p-2 bg-cyber-dark rounded">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-xs text-gray-200">{action.action}</span>
                        <span className={`px-2 py-0.5 rounded text-xs border ${PRIORITY_COLORS[action.priority]}`}>
                          {action.priority}
                        </span>
                      </div>
                      <p className="text-xs text-gray-500">{action.description}</p>
                      <button className="mt-1.5 text-xs px-2 py-1 bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/20 rounded hover:bg-cyber-primary/20 transition-colors">
                        Execute
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
                <h3 className="text-sm font-semibold text-gray-200 mb-3">Kill Chain</h3>
                <div className="space-y-1.5">
                  {blastData.kill_chain.map((phase, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <div className={`w-4 h-4 rounded-full flex items-center justify-center text-xs ${
                        phase.completed ? 'bg-red-500/30 text-red-400' : 'bg-gray-700 text-gray-500'
                      }`}>
                        {phase.completed ? '✓' : (i + 1)}
                      </div>
                      <div className="flex-1">
                        <span className={`px-2 py-0.5 rounded text-xs border ${KILL_CHAIN_COLORS[phase.phase] || 'bg-gray-500/20 text-gray-400 border-gray-500/30'}`}>
                          {phase.phase.replace('_', ' ')}
                        </span>
                        <p className="text-xs text-gray-500 mt-0.5">{phase.description}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-8 text-center">
              <FiCrosshair className="text-4xl text-gray-600 mx-auto mb-3" />
              <h3 className="text-sm font-semibold text-gray-400 mb-1">Blast Radius Analysis</h3>
              <p className="text-xs text-gray-600 mb-4">Enter an entity and click "Calculate Blast Radius" to analyze potential attack paths</p>
              <div className="space-y-2 text-left text-xs text-gray-600">
                <div className="flex items-start gap-2">
                  <FiChevronRight className="text-cyber-primary mt-0.5 shrink-0" />
                  <span>Identifies lateral movement paths</span>
                </div>
                <div className="flex items-start gap-2">
                  <FiChevronRight className="text-cyber-primary mt-0.5 shrink-0" />
                  <span>Calculates risk propagation scores</span>
                </div>
                <div className="flex items-start gap-2">
                  <FiChevronRight className="text-cyber-primary mt-0.5 shrink-0" />
                  <span>Maps data exposure and impact</span>
                </div>
                <div className="flex items-start gap-2">
                  <FiChevronRight className="text-cyber-primary mt-0.5 shrink-0" />
                  <span>Provides containment recommendations</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}