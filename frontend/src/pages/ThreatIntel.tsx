import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiShield, FiDatabase, FiSearch } from 'react-icons/fi'
import api from '../lib/api'
import { ThreatIntelEntry, PaginatedResponse } from '../types/api'

const typeColors = {
  ip: 'bg-cyber-secondary/10 text-cyber-secondary',
  domain: 'bg-cyber-primary/10 text-cyber-primary',
  hash: 'bg-purple-500/10 text-purple-400',
  url: 'bg-cyber-warning/10 text-cyber-warning',
  email: 'bg-blue-500/10 text-blue-400',
}

export default function ThreatIntel() {
  const [search, setSearch] = useState('')
  const [type, setType] = useState<string>('')
  const [page] = useState(1)

  const { data: entries, isLoading } = useQuery<PaginatedResponse<ThreatIntelEntry>>({
    queryKey: ['threat-intel', page, type],
    queryFn: async () => {
      const params = new URLSearchParams({ page: page.toString(), per_page: '20' })
      if (type) params.append('type', type)
      const res = await api.get(`/api/threatintel/entries?${params}`)
      return res.data
    },
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Threat Intelligence</h1>
        <div className="flex gap-2">
          <button className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary">
            <FiDatabase />
            <span>Import Feed</span>
          </button>
          <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg">
            <FiSearch />
            <span>Lookup</span>
          </button>
        </div>
      </div>

      {/* Search */}
      <div className="bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <div className="flex gap-4">
          <div className="flex-1 relative">
            <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            <input
              type="text"
              placeholder="Search IPs, domains, hashes..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-10 pr-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
            />
          </div>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
          >
            <option value="">All Types</option>
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="hash">Hash</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
          </select>
        </div>
      </div>

      {/* Threat Intel Entries */}
      <div className="space-y-3">
        {isLoading ? (
          <div className="text-center py-8 text-gray-500">Loading...</div>
        ) : entries?.data.length === 0 ? (
          <div className="text-center py-8 text-gray-500">No entries found</div>
        ) : (
          entries?.data.map((entry) => (
            <div key={entry.id} className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
              <div className="flex items-start justify-between">
                <div className="flex items-start gap-3">
                  <FiShield className="text-xl text-cyber-primary mt-1" />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-gray-200">{entry.value}</span>
                      <span className={`px-2 py-0.5 rounded text-xs ${typeColors[entry.type]}`}>
                        {entry.type}
                      </span>
                    </div>
                    <p className="text-sm text-gray-400 mt-1">{entry.threat_type}</p>
                    <div className="flex flex-wrap gap-2 mt-2">
                      {entry.tags.map((tag) => (
                        <span key={tag} className="px-2 py-0.5 rounded bg-gray-500/10 text-gray-400 text-xs">
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-gray-400">Confidence:</span>
                    <span className={`font-semibold ${
                      entry.confidence >= 80 ? 'text-cyber-danger' :
                      entry.confidence >= 50 ? 'text-cyber-warning' : 'text-gray-400'
                    }`}>
                      {entry.confidence}%
                    </span>
                  </div>
                  <div className="text-xs text-gray-500 mt-1">
                    Source: {entry.source}
                  </div>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}