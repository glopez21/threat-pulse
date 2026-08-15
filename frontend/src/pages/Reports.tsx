import React, { useState } from 'react'
import { FiDownload, FiFileText, FiCalendar, FiActivity, FiShield, FiAlertTriangle, FiCheckCircle, FiClock } from 'react-icons/fi'

interface ReportTemplate {
  id: string
  name: string
  description: string
  icon: React.ComponentType<{ className?: string }>
  category: string
  format: 'PDF' | 'CSV' | 'JSON'
}

interface GeneratedReport {
  id: string
  name: string
  type: 'PDF' | 'CSV'
  date: string
  size: string
  status: 'ready' | 'generating'
}

const reportTemplates: ReportTemplate[] = [
  { id: '1', name: 'Executive Summary', description: 'High-level security overview for leadership', icon: FiShield, category: 'Security', format: 'PDF' },
  { id: '2', name: 'Incident Report', description: 'Detailed analysis of security incidents', icon: FiAlertTriangle, category: 'Incidents', format: 'PDF' },
  { id: '3', name: 'Vulnerability Assessment', description: 'Vulnerability scan results and remediation', icon: FiShield, category: 'Vulnerabilities', format: 'PDF' },
  { id: '4', name: 'Network Traffic Analysis', description: 'Network activity and anomaly summary', icon: FiActivity, category: 'Network', format: 'CSV' },
  { id: '5', name: 'Threat Intelligence Summary', description: 'IOCs, threat feeds, and intel updates', icon: FiShield, category: 'Threat Intel', format: 'PDF' },
  { id: '6', name: 'Compliance Report', description: 'Regulatory compliance status (SOC2, ISO)', icon: FiCheckCircle, category: 'Compliance', format: 'PDF' },
  { id: '7', name: 'Daily Operations Summary', description: 'Daily SOC activity and metrics', icon: FiCalendar, category: 'Operations', format: 'PDF' },
  { id: '8', name: 'User Activity Audit', description: 'User actions and access logs', icon: FiClock, category: 'Audit', format: 'CSV' },
]

const recentReports: GeneratedReport[] = [
  { id: '1', name: 'Weekly Security Summary - W2 2024', type: 'PDF', date: '2024-01-15', size: '2.4 MB', status: 'ready' },
  { id: '2', name: 'Incident Analysis - INC-1234', type: 'PDF', date: '2024-01-14', size: '1.8 MB', status: 'ready' },
  { id: '3', name: 'Vulnerability Assessment - Jan 2024', type: 'PDF', date: '2024-01-13', size: '3.2 MB', status: 'ready' },
  { id: '4', name: 'Network Traffic - 2024-01-12', type: 'CSV', date: '2024-01-12', size: '15.6 MB', status: 'ready' },
  { id: '5', name: 'Threat Intel IOC Export', type: 'CSV', date: '2024-01-11', size: '856 KB', status: 'ready' },
]

export default function Reports() {
  const [showGenerateModal, setShowGenerateModal] = useState(false)
  const [selectedTemplate, setSelectedTemplate] = useState<ReportTemplate | null>(null)
  const [dateRange, setDateRange] = useState({ from: '2024-01-01', to: '2024-01-15' })
  const [generating, setGenerating] = useState(false)

  const handleGenerate = () => {
    setGenerating(true)
    setTimeout(() => {
      setGenerating(false)
      setShowGenerateModal(false)
      alert('Report generated successfully!')
    }, 2000)
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Reports</h1>
          <p className="text-gray-400 text-sm mt-1">Generate and download security reports</p>
        </div>
        <button 
          onClick={() => setShowGenerateModal(true)}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
        >
          <FiFileText />
          <span>Generate Report</span>
        </button>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiFileText className="text-cyber-primary" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">{recentReports.length}</p>
              <p className="text-gray-400 text-sm">Reports Generated</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-warning/20 flex items-center justify-center">
              <FiAlertTriangle className="text-cyber-warning" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">12</p>
              <p className="text-gray-400 text-sm">Open Incidents</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-danger/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-danger/20 flex items-center justify-center">
              <FiShield className="text-cyber-danger" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">47</p>
              <p className="text-gray-400 text-sm">Vulnerabilities</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-secondary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-secondary/20 flex items-center justify-center">
              <FiCheckCircle className="text-cyber-secondary" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">98%</p>
              <p className="text-gray-400 text-sm">Compliance Score</p>
            </div>
          </div>
        </div>
      </div>

      {/* Report Templates */}
      <div>
        <h2 className="text-lg font-semibold text-gray-200 mb-4">Report Templates</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {reportTemplates.map((template) => (
            <div 
              key={template.id} 
              className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 hover:border-cyber-primary/30 cursor-pointer transition-colors"
              onClick={() => {
                setSelectedTemplate(template)
                setShowGenerateModal(true)
              }}
            >
              <div className="flex items-center gap-3 mb-3">
                <div className="w-10 h-10 rounded-lg bg-cyber-primary/10 flex items-center justify-center">
                  <template.icon className="text-cyber-primary" />
                </div>
                <div>
                  <h3 className="font-semibold text-gray-200">{template.name}</h3>
                  <span className="text-xs text-gray-500">{template.format}</span>
                </div>
              </div>
              <p className="text-sm text-gray-400">{template.description}</p>
              <span className="inline-block mt-3 px-2 py-0.5 rounded text-xs bg-cyber-primary/10 text-cyber-primary">
                {template.category}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Recent Reports */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10">
        <div className="p-4 border-b border-cyber-primary/10">
          <h2 className="text-lg font-semibold text-gray-200">Recent Reports</h2>
        </div>
        <table className="w-full">
          <thead>
            <tr className="border-b border-cyber-primary/10">
              <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Name</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Type</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Date</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Size</th>
              <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Actions</th>
            </tr>
          </thead>
          <tbody>
            {recentReports.map((report) => (
              <tr key={report.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <FiFileText className="text-gray-400" />
                    <span className="text-gray-200">{report.name}</span>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <span className={`px-2 py-0.5 rounded text-xs ${
                    report.type === 'PDF' ? 'bg-cyber-secondary/10 text-cyber-secondary' : 'bg-cyber-primary/10 text-cyber-primary'
                  }`}>
                    {report.type}
                  </span>
                </td>
                <td className="px-4 py-3 text-gray-400">{report.date}</td>
                <td className="px-4 py-3 text-gray-400">{report.size}</td>
                <td className="px-4 py-3">
                  <button className="flex items-center gap-1 text-cyber-primary hover:underline text-sm">
                    <FiDownload className="text-sm" />
                    Download
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Generate Modal */}
      {showGenerateModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setShowGenerateModal(false)}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-cyber-primary/10">
              <h2 className="text-xl font-bold text-gray-100">Generate Report</h2>
              <p className="text-gray-400 text-sm mt-1">Configure and generate a new report</p>
            </div>
            
            <div className="p-6 space-y-4">
              {selectedTemplate ? (
                <div className="bg-cyber-dark p-4 rounded-lg">
                  <div className="flex items-center gap-3">
                    <selectedTemplate.icon className="text-2xl text-cyber-primary" />
                    <div>
                      <h3 className="font-semibold text-gray-200">{selectedTemplate.name}</h3>
                      <p className="text-gray-400 text-sm">{selectedTemplate.description}</p>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-gray-400 text-sm">Select a template from above</div>
              )}

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-gray-400 text-sm mb-2">From Date</label>
                  <input
                    type="date"
                    value={dateRange.from}
                    onChange={(e) => setDateRange({...dateRange, from: e.target.value})}
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary"
                  />
                </div>
                <div>
                  <label className="block text-gray-400 text-sm mb-2">To Date</label>
                  <input
                    type="date"
                    value={dateRange.to}
                    onChange={(e) => setDateRange({...dateRange, to: e.target.value})}
                    className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary"
                  />
                </div>
              </div>

              <div>
                <label className="block text-gray-400 text-sm mb-2">Options</label>
                <div className="space-y-2">
                  <label className="flex items-center gap-2 text-gray-300">
                    <input type="checkbox" defaultChecked className="w-4 h-4" />
                    Include charts and visualizations
                  </label>
                  <label className="flex items-center gap-2 text-gray-300">
                    <input type="checkbox" defaultChecked className="w-4 h-4" />
                    Include executive summary
                  </label>
                  <label className="flex items-center gap-2 text-gray-300">
                    <input type="checkbox" className="w-4 h-4" />
                    Email when complete
                  </label>
                </div>
              </div>
            </div>

            <div className="p-4 border-t border-cyber-primary/10 flex justify-end gap-3">
              <button onClick={() => setShowGenerateModal(false)} className="px-4 py-2 text-gray-400 hover:text-gray-200">
                Cancel
              </button>
              <button 
                onClick={handleGenerate}
                disabled={!selectedTemplate || generating}
                className="px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 disabled:opacity-50"
              >
                {generating ? 'Generating...' : 'Generate Report'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}