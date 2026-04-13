import { useState } from 'react'
import { FiFilter, FiDownload, FiSearch, FiCalendar } from 'react-icons/fi'

const mockActivities = [
  { id: 1, timestamp: '2024-01-15 14:32:15', user: 'admin', action: 'Login', resource: 'Auth Service', ip: '192.168.1.100', status: 'Success' },
  { id: 2, timestamp: '2024-01-15 14:30:45', user: 'analyst1', action: 'View Incident', resource: 'INC-1234', ip: '192.168.1.105', status: 'Success' },
  { id: 3, timestamp: '2024-01-15 14:28:22', user: 'admin', action: 'Create Incident', resource: 'INC-1256', ip: '192.168.1.100', status: 'Success' },
  { id: 4, timestamp: '2024-01-15 14:25:11', user: 'analyst2', action: 'Update Vulnerability', resource: 'CVE-2024-5678', ip: '192.168.1.110', status: 'Success' },
  { id: 5, timestamp: '2024-01-15 14:22:08', user: 'system', action: 'Run Scan', resource: 'Network Scan', ip: '127.0.0.1', status: 'Success' },
  { id: 6, timestamp: '2024-01-15 14:18:33', user: 'admin', action: 'Delete Alert', resource: 'Alert-456', ip: '192.168.1.100', status: 'Success' },
  { id: 7, timestamp: '2024-01-15 14:15:20', user: 'analyst1', action: 'Export Report', resource: 'Weekly Report', ip: '192.168.1.105', status: 'Success' },
  { id: 8, timestamp: '2024-01-15 14:12:45', user: 'system', action: 'Update Threat Intel', resource: 'MISP Feed', ip: '127.0.0.1', status: 'Success' },
  { id: 9, timestamp: '2024-01-15 14:10:22', user: 'admin', action: 'Modify Settings', resource: 'Email Config', ip: '192.168.1.100', status: 'Success' },
  { id: 10, timestamp: '2024-01-15 14:08:15', user: 'analyst2', action: 'Login Failed', resource: 'Auth Service', ip: '192.168.1.150', status: 'Failed' },
]

const actionTypes = ['All', 'Login', 'Logout', 'Create', 'Update', 'Delete', 'View', 'Export', 'Run Scan']

export default function ActivityLog() {
  const [filter, setFilter] = useState('All')
  const [searchTerm, setSearchTerm] = useState('')

  const filteredActivities = mockActivities.filter(activity => {
    const matchesFilter = filter === 'All' || activity.action.includes(filter)
    const matchesSearch = activity.user.toLowerCase().includes(searchTerm.toLowerCase()) ||
      activity.action.toLowerCase().includes(searchTerm.toLowerCase()) ||
      activity.resource.toLowerCase().includes(searchTerm.toLowerCase())
    return matchesFilter && matchesSearch
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Activity Audit Log</h1>
          <p className="text-gray-400 text-sm mt-1">Track all user actions and system events</p>
        </div>
        <button className="flex items-center gap-2 px-4 py-2 bg-cyber-primary/10 text-cyber-primary rounded-lg hover:bg-cyber-primary/20">
          <FiDownload className="text-lg" />
          Export Log
        </button>
      </div>

      {/* Filters */}
      <div className="flex items-center gap-4 bg-cyber-darker p-4 rounded-lg border border-cyber-primary/10">
        <div className="flex items-center gap-2">
          <FiSearch className="text-gray-400" />
          <input
            type="text"
            placeholder="Search by user, action, or resource..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="bg-cyber-dark border border-cyber-primary/20 rounded-lg px-3 py-2 text-sm text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary w-80"
          />
        </div>
        <div className="flex items-center gap-2">
          <FiFilter className="text-gray-400" />
          <select
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="bg-cyber-dark border border-cyber-primary/20 rounded-lg px-3 py-2 text-sm text-gray-300 focus:outline-none focus:border-cyber-primary"
          >
            {actionTypes.map(type => (
              <option key={type} value={type}>{type}</option>
            ))}
          </select>
        </div>
        <div className="flex items-center gap-2 ml-auto text-sm text-gray-400">
          <FiCalendar className="text-gray-400" />
          <span>Showing {filteredActivities.length} entries</span>
        </div>
      </div>

      {/* Activity Table */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
        <table className="w-full">
          <thead className="bg-cyber-primary/5 border-b border-cyber-primary/10">
            <tr>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Timestamp</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">User</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Action</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Resource</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">IP Address</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-cyber-primary/10">
            {filteredActivities.map((activity) => (
              <tr key={activity.id} className="hover:bg-cyber-primary/5">
                <td className="p-4 text-gray-300 font-mono text-sm">{activity.timestamp}</td>
                <td className="p-4">
                  <span className="px-2 py-1 rounded bg-cyber-primary/10 text-cyber-primary text-sm">
                    {activity.user}
                  </span>
                </td>
                <td className="p-4 text-gray-300">{activity.action}</td>
                <td className="p-4 text-gray-400 font-mono text-sm">{activity.resource}</td>
                <td className="p-4 text-gray-400 font-mono text-sm">{activity.ip}</td>
                <td className="p-4">
                  <span className={`px-2 py-1 rounded text-xs ${
                    activity.status === 'Success' 
                      ? 'bg-cyber-primary/10 text-cyber-primary' 
                      : 'bg-cyber-danger/10 text-cyber-danger'
                  }`}>
                    {activity.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}