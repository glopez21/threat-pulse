import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiShield, FiSearch, FiCheckCircle, FiXCircle, FiAlertCircle, FiWifi, FiExternalLink } from 'react-icons/fi'
import api from '../lib/api'
import { ThreatIntelEntry, PaginatedResponse } from '../types/api'

const typeColors = {
  ip: 'bg-cyber-secondary/10 text-cyber-secondary',
  domain: 'bg-cyber-primary/10 text-cyber-primary',
  hash: 'bg-purple-500/10 text-purple-400',
  url: 'bg-cyber-warning/10 text-cyber-warning',
  email: 'bg-blue-500/10 text-blue-400',
}

const threatLevelColors = {
  critical: 'text-cyber-danger',
  malicious: 'text-orange-500',
  suspicious: 'text-cyber-warning',
  benign: 'text-green-500',
  unknown: 'text-gray-500',
}

interface FeedStatus {
  name: string
  status: 'connected' | 'not_configured' | 'error'
  lastCheck?: string
}

interface LookupResult {
  value: string
  type: string
  threat_level: string
  confidence: number
  sources_queried: number
  sources_matched: number
  results: Array<{
    source: string
    confidence: number
    threat_type: string
    threat_level: string
  }>
  recommendations: string[]
}

const defaultFeeds: FeedStatus[] = [
  { name: 'AbuseIPDB', status: 'not_configured' },
  { name: 'AlienVault OTX', status: 'not_configured' },
  { name: 'URLhaus', status: 'connected' },
  { name: 'Hybrid Analysis', status: 'not_configured' },
  { name: 'Shodan', status: 'not_configured' },
  { name: 'VirusTotal', status: 'not_configured' },
  { name: 'MISP', status: 'not_configured' },
  { name: 'ThreatFox', status: 'not_configured' },
]

export default function ThreatIntel() {
  const [search, setSearch] = useState('')
  const [type, setType] = useState<string>('')
  const [page] = useState(1)
  const [panelOpen, setPanelOpen] = useState(false)
  const [lookupValue, setLookupValue] = useState('')
  const [lookupResult, setLookupResult] = useState<LookupResult | null>(null)
  const [lookupLoading, setLookupLoading] = useState(false)

  const { data: entries, isLoading } = useQuery<PaginatedResponse<ThreatIntelEntry>>({
    queryKey: ['threat-intel', page, type],
    queryFn: async () => {
      const params = new URLSearchParams({ page: page.toString(), per_page: '20' })
      if (type) params.append('type', type)
      const res = await api.get(`/api/threatintel/entries?${params}`)
      return res.data
    },
  })

  const { data: feeds } = useQuery<{ feeds: Array<{ name: string; configured: boolean; env_var?: string; status: string }> }>({
    queryKey: ['threat-intel-feeds'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/threatintel/feeds/status')
        return res.data
      } catch {
        return null
      }
    },
    refetchInterval: 60000,
  })

  const feedStatuses: FeedStatus[] = feeds?.feeds
    ? feeds.feeds.map((f) => ({
        name: f.name,
        status: f.configured ? 'connected' as const : 'not_configured' as const,
      }))
    : defaultFeeds

  const handleLookup = async () => {
    if (!lookupValue.trim()) return
    setLookupLoading(true)
    setPanelOpen(true)
    try {
      const res = await api.get(`/api/threatintel/enrich/${encodeURIComponent(lookupValue.trim())}`)
      const data = res.data
      setLookupResult({
        value: data.value || lookupValue,
        type: data.ioc_type || data.type || 'unknown',
        threat_level: data.overall_threat_level || 'unknown',
        confidence: data.overall_confidence ?? 0,
        sources_queried: data.sources_queried ?? 0,
        sources_matched: data.sources_matched ?? 0,
        results: (data.results || []).map((r: { source?: string; confidence?: number; threat_type?: string; threat_level?: string }) => ({
          source: r.source || 'Unknown',
          confidence: r.confidence ?? 0,
          threat_type: r.threat_type || '',
          threat_level: r.threat_level || 'unknown',
        })),
        recommendations: data.recommendations || [],
      })
    } catch {
      setLookupResult({
        value: lookupValue,
        type: 'unknown',
        threat_level: 'unknown',
        confidence: 0,
        sources_queried: 0,
        sources_matched: 0,
        results: [],
        recommendations: [],
      })
    } finally {
      setLookupLoading(false)
    }
  }

  const getFeedStatusIcon = (status: FeedStatus['status']) => {
    switch (status) {
      case 'connected':
        return <FiCheckCircle className="text-green-500" />
      case 'not_configured':
        return <FiXCircle className="text-gray-500" />
      case 'error':
        return <FiAlertCircle className="text-cyber-danger" />
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Threat Intelligence</h1>
        <div className="flex gap-2">
          <button 
            onClick={() => setPanelOpen(!panelOpen)}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary"
          >
            <FiWifi />
            <span>Feeds</span>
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

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Main Column */}
        <div className="lg:col-span-3 space-y-3">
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

        {/* Feed Status Side Panel */}
        {panelOpen && (
          <div className="lg:col-span-1">
            <div className="bg-cyber-darker rounded-lg border border-cyber-primary/20 p-4 sticky top-4">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-lg font-semibold text-gray-200">Feed Status</h3>
                <button onClick={() => setPanelOpen(false)} className="text-gray-500 hover:text-gray-300">
                  ✕
                </button>
              </div>
              
              <div className="space-y-2">
                {feedStatuses.map((feed) => (
                  <div key={feed.name} className="flex items-center justify-between p-2 bg-cyber-dark rounded">
                    <span className="text-gray-300 text-sm">{feed.name}</span>
                    <div className="flex items-center gap-1">
                      {getFeedStatusIcon(feed.status)}
                      <span className={`text-xs ${
                        feed.status === 'connected' ? 'text-green-500' :
                        feed.status === 'error' ? 'text-cyber-danger' : 'text-gray-500'
                      }`}>
                        {feed.status === 'connected' ? 'Active' : 
                         feed.status === 'error' ? 'Error' : 'Not configured'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="mt-6 pt-4 border-t border-cyber-primary/20">
                <h4 className="text-sm font-semibold text-gray-300 mb-3">Quick Lookup</h4>
                <div className="space-y-2">
                  <input
                    type="text"
                    placeholder="Enter IP, domain, hash..."
                    value={lookupValue}
                    onChange={(e) => setLookupValue(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleLookup()}
                    className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded text-gray-200 text-sm"
                  />
                  <button
                    onClick={handleLookup}
                    disabled={lookupLoading || !lookupValue.trim()}
                    className="w-full flex items-center justify-center gap-2 px-3 py-2 bg-cyber-primary text-cyber-dark rounded text-sm disabled:opacity-50"
                  >
                    <FiSearch />
                    {lookupLoading ? 'Searching...' : 'Lookup'}
                  </button>
                </div>
              </div>

              {lookupResult && (
                <div className="mt-4 pt-4 border-t border-cyber-primary/20">
                  <h4 className="text-sm font-semibold text-gray-300 mb-2">Result</h4>
                  <div className="bg-cyber-dark p-3 rounded">
                    <p className="font-mono text-gray-200 text-sm">{lookupResult.value}</p>
                    <div className="flex items-center gap-2 mt-2">
                      <span className="text-gray-400 text-xs">Threat:</span>
                      <span className={`text-sm font-semibold ${threatLevelColors[lookupResult.threat_level as keyof typeof threatLevelColors] || 'text-gray-500'}`}>
                        {lookupResult.threat_level.toUpperCase()}
                      </span>
                      <span className="text-gray-500">•</span>
                      <span className="text-gray-400 text-xs">{lookupResult.confidence}%</span>
                    </div>
                    {lookupResult.results.length > 0 && (
                      <div className="mt-2 space-y-1">
                        {lookupResult.results.map((r, i) => (
                          <div key={i} className="flex justify-between text-xs">
                            <span className="text-gray-500">{r.source}</span>
                            <span className="text-gray-400">{r.confidence}%</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <div className="mt-4 pt-4 border-t border-cyber-primary/20">
                <a 
                  href="https://www.abuseipdb.com/account/api" 
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-2 text-xs text-gray-500 hover:text-gray-300"
                >
                  <FiExternalLink />
                  Get API Keys
                </a>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}