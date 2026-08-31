import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiGlobe, FiShield, FiAlertTriangle, FiExternalLink, FiClock } from 'react-icons/fi'
import axios from 'axios'

const NEWS_BASE = import.meta.env.VITE_NEWSINTEL_URL || '/api/newsintel'

const api = axios.create({ baseURL: NEWS_BASE })
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

export default function NewsIntel() {
  const [activeTab, setActiveTab] = useState<'news' | 'iocs' | 'cves'>('news')

  const { data: articles } = useQuery({
    queryKey: ['news-articles'],
    queryFn: () => api.get('/api/v1/articles/recent').then(r => r.data),
  })

  const { data: iocs } = useQuery({
    queryKey: ['news-iocs'],
    queryFn: () => api.get('/api/v1/iocs', { params: { limit: 50 } }).then(r => r.data),
  })

  const { data: cves } = useQuery({
    queryKey: ['news-cves'],
    queryFn: () => api.get('/api/v1/cves', { params: { limit: 50 } }).then(r => r.data),
  })

  const { data: iocStats } = useQuery({
    queryKey: ['ioc-stats'],
    queryFn: () => api.get('/api/v1/iocs/stats').then(r => r.data),
  })

  const { data: cveSummary } = useQuery({
    queryKey: ['cve-summary'],
    queryFn: () => api.get('/api/v1/cves/stats/summary').then(r => r.data),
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
            <FiGlobe className="text-cyber-primary" /> Threat Intelligence News
          </h1>
          <p className="text-gray-400 mt-1">Cybersecurity news aggregation with IOC extraction and CVE tracking</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
          <div className="text-2xl font-bold text-cyber-primary">{articles?.length || 0}</div>
          <div className="text-gray-400 text-sm">Articles</div>
        </div>
        <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
          <div className="text-2xl font-bold text-yellow-400">{iocStats?.total || 0}</div>
          <div className="text-gray-400 text-sm">IOCs Extracted</div>
        </div>
        <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
          <div className="text-2xl font-bold text-orange-400">{cveSummary?.unique_cves || 0}</div>
          <div className="text-gray-400 text-sm">Unique CVEs</div>
        </div>
        <div className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4">
          <div className="text-2xl font-bold text-red-400">{cveSummary?.by_severity?.critical || 0}</div>
          <div className="text-gray-400 text-sm">Critical CVEs</div>
        </div>
      </div>

      <div className="flex gap-2 border-b border-cyber-primary/20 pb-3">
        {(['news', 'iocs', 'cves'] as const).map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)} className={tabClasses(tab)}>
            {tab === 'news' && <FiGlobe className="inline mr-1" />}
            {tab === 'iocs' && <FiShield className="inline mr-1" />}
            {tab === 'cves' && <FiAlertTriangle className="inline mr-1" />}
            {tab === 'news' ? 'News' : tab === 'iocs' ? 'IOCs' : 'CVEs'}
          </button>
        ))}
      </div>

      {activeTab === 'news' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {articles?.map((article: { id: string; source: string; date?: string; title: string; content?: string; url?: string }) => (
            <a
              key={article.id}
              href={article.url}
              target="_blank"
              rel="noreferrer"
              className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4 hover:border-cyber-primary/30 transition-colors"
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs text-cyber-primary">{article.source}</span>
                <span className="text-xs text-gray-500">{article.date || ''}</span>
              </div>
              <h3 className="text-white font-medium text-sm mb-2 line-clamp-2">{article.title}</h3>
              <p className="text-gray-400 text-xs mb-3 line-clamp-3">{article.content?.slice(0, 200)}</p>
              <span className="inline-flex items-center gap-1 text-xs text-cyber-primary">
                Read full story <FiExternalLink className="inline" />
              </span>
            </a>
          ))}
          {!articles?.length && (
            <p className="text-center text-gray-500 text-sm col-span-full py-4">No news available</p>
          )}
        </div>
      )}

      {activeTab === 'iocs' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">Extracted IOCs</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {iocs?.map((ioc: { id: string; ioc_type: string; severity: string; value: string; source: string }) => (
              <div key={ioc.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-3">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-mono text-cyber-primary">{ioc.ioc_type}</span>
                  <span className={`px-1.5 py-0.5 rounded text-xs ${
                    ioc.severity === 'high' ? 'bg-red-500/20 text-red-400' :
                    ioc.severity === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                    'bg-gray-500/20 text-gray-400'
                  }`}>{ioc.severity}</span>
                </div>
                <code className="text-white text-xs block truncate">{ioc.value}</code>
                <div className="text-xs text-gray-500 mt-1">Source: {ioc.source}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'cves' && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold text-white">CVE Mentions</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {cves?.map((cve: { id: string; cve_id: string; severity: string; cvss_score?: number; description?: string }) => (
              <div key={cve.id} className="bg-cyber-darker border border-cyber-primary/10 rounded-lg p-3">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-sm font-mono text-red-400 font-bold">{cve.cve_id}</span>
                  <span className={`px-1.5 py-0.5 rounded text-xs ${
                    cve.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                    cve.severity === 'high' ? 'bg-orange-500/20 text-orange-400' :
                    'bg-yellow-500/20 text-yellow-400'
                  }`}>{cve.severity}</span>
                </div>
                {cve.cvss_score && <div className="text-xs text-gray-400">CVSS: {cve.cvss_score}</div>}
                {cve.description && <p className="text-gray-400 text-xs mt-1 line-clamp-2">{cve.description}</p>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
