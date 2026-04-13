import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiGlobe as FiNetwork, FiRefreshCw } from 'react-icons/fi'
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts'
import api from '../lib/api'
import { NetworkFlow, PaginatedResponse } from '../types/api'

export default function NetworkMonitor() {
  const [page] = useState(1)

  const { data: flows, isLoading, refetch } = useQuery<PaginatedResponse<NetworkFlow>>({
    queryKey: ['network-flows', page],
    queryFn: async () => {
      const res = await api.get(`/api/network/flows?page=${page}&per_page=20`)
      return res.data
    },
    refetchInterval: 10000,
  })

  const trafficData = [
    { time: '00:00', bytes: 1200000, packets: 4500 },
    { time: '04:00', bytes: 800000, packets: 2800 },
    { time: '08:00', bytes: 2100000, packets: 7800 },
    { time: '12:00', bytes: 3400000, packets: 12400 },
    { time: '16:00', bytes: 2900000, packets: 10200 },
    { time: '20:00', bytes: 1800000, packets: 6400 },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Network Monitor</h1>
        <button
          onClick={() => refetch()}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary transition-colors"
        >
          <FiRefreshCw />
          <span>Refresh</span>
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <FiActivity className="text-2xl text-cyber-primary" />
            <div>
              <p className="text-gray-400 text-sm">Active Connections</p>
              <p className="text-xl font-bold text-gray-200">1,234</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <FiNetwork className="text-2xl text-cyber-secondary" />
            <div>
              <p className="text-gray-400 text-sm">Bandwidth (Mbps)</p>
              <p className="text-xl font-bold text-gray-200">845.6</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <FiActivity className="text-2xl text-cyber-warning" />
            <div>
              <p className="text-gray-400 text-sm">Packets/sec</p>
              <p className="text-xl font-bold text-gray-200">12,456</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <FiNetwork className="text-2xl text-cyber-danger" />
            <div>
              <p className="text-gray-400 text-sm">Anomalies</p>
              <p className="text-xl font-bold text-gray-200">3</p>
            </div>
          </div>
        </div>
      </div>

      {/* Traffic Chart */}
      <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
        <h3 className="text-lg font-semibold text-gray-200 mb-4">Network Traffic (Last 24h)</h3>
        <ResponsiveContainer width="100%" height={200}>
          <LineChart data={trafficData}>
            <XAxis dataKey="time" stroke="#666" />
            <YAxis stroke="#666" />
            <Tooltip contentStyle={{ background: '#1a1a2e', border: '1px solid #00ff88' }} />
            <Line type="monotone" dataKey="bytes" stroke="#00ff88" strokeWidth={2} name="Bytes" />
            <Line type="monotone" dataKey="packets" stroke="#00ccff" strokeWidth={2} name="Packets" />
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* Network Flows */}
      <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-cyber-primary/10">
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Timestamp</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Source</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Destination</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Protocol</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Bytes</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium">Packets</th>
            </tr>
          </thead>
          <tbody className="font-mono">
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                  Loading...
                </td>
              </tr>
            ) : flows?.data.map((flow) => (
              <tr key={flow.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                <td className="px-4 py-2 text-gray-400">{new Date(flow.timestamp).toLocaleTimeString()}</td>
                <td className="px-4 py-2 text-cyber-secondary">{flow.source_ip}:{flow.source_port}</td>
                <td className="px-4 py-2 text-cyber-primary">{flow.destination_ip}:{flow.destination_port}</td>
                <td className="px-4 py-2 text-gray-300">{flow.protocol}</td>
                <td className="px-4 py-2 text-gray-300">{(flow.bytes / 1024).toFixed(2)} KB</td>
                <td className="px-4 py-2 text-gray-300">{flow.packets}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}