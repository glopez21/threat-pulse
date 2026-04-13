import { useState } from 'react'
import { Outlet, NavLink } from 'react-router-dom'
import { 
  FiShield, FiAlertTriangle, FiActivity, FiGlobe, 
  FiSearch, FiDatabase, FiBook, FiFileText, FiSettings,
  FiLogOut, FiUser, FiBell, FiGrid, FiZap, FiClipboard, FiBox, FiUsers
} from 'react-icons/fi'
import { useAuthStore } from '../stores/auth'

const navItems = [
  { to: '/', label: 'Dashboard', icon: FiActivity },
  { to: '/system-status', label: 'System Status', icon: FiGrid },
  { to: '/containers', label: 'Containers', icon: FiBox },
  { to: '/activity-log', label: 'Activity Log', icon: FiClipboard },
  { to: '/users', label: 'Users', icon: FiUsers },
  { to: '/incidents', label: 'Incidents', icon: FiAlertTriangle },
  { to: '/siem', label: 'SIEM Logs', icon: FiDatabase },
  { to: '/network', label: 'Network', icon: FiGlobe },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: FiSearch },
  { to: '/threat-intel', label: 'Threat Intel', icon: FiShield },
  { to: '/playbooks', label: 'Playbooks', icon: FiBook },
  { to: '/reports', label: 'Reports', icon: FiFileText },
  { to: '/settings', label: 'Settings', icon: FiSettings },
]

export default function Layout() {
  const { user, logout } = useAuthStore()
  const [sidebarOpen, setSidebarOpen] = useState(true)

  return (
    <div className="flex h-screen bg-cyber-dark">
      {/* Sidebar */}
      <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} bg-cyber-darker border-r border-cyber-primary/20 transition-all duration-300`}>
        <div className="flex items-center justify-between p-4 border-b border-cyber-primary/20">
          {sidebarOpen && (
            <div className="flex items-center gap-2">
              <FiShield className="text-cyber-primary text-2xl" />
              <span className="text-cyber-primary font-bold text-lg">ThreatPulse</span>
            </div>
          )}
          <button 
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="text-gray-400 hover:text-cyber-primary transition-colors"
          >
            <FiActivity className="text-xl" />
          </button>
        </div>

        <nav className="p-2">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded-lg mb-1 transition-all ${
                  isActive
                    ? 'bg-cyber-primary/10 text-cyber-primary border-l-2 border-cyber-primary'
                    : 'text-gray-400 hover:bg-cyber-primary/5 hover:text-cyber-primary'
                } ${!sidebarOpen && 'justify-center'}`
              }
            >
              <Icon className="text-lg" />
              {sidebarOpen && <span>{label}</span>}
            </NavLink>
          ))}
        </nav>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Header */}
        <header className="h-16 bg-cyber-darker border-b border-cyber-primary/20 flex items-center justify-between px-6">
          <div className="flex items-center gap-6">
            <h1 className="text-lg font-semibold text-gray-200">Real-time Threat Intelligence</h1>
            {/* Global Search */}
            <div className="relative">
              <input
                type="text"
                placeholder="Search incidents, logs, threats..."
                className="w-80 bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 pl-10 text-sm text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
              />
              <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            </div>
          </div>
          <div className="flex items-center gap-4">
            {/* Notifications */}
            <button className="relative text-gray-400 hover:text-cyber-primary transition-colors p-2">
              <FiBell className="text-xl" />
              <span className="absolute top-0 right-0 w-4 h-4 bg-cyber-danger rounded-full text-xs flex items-center justify-center text-white">
                3
              </span>
            </button>
            {/* System Status */}
            <div className="flex items-center gap-2 text-sm text-gray-400">
              <FiZap className="text-cyber-primary" />
              <span>System Healthy</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-full bg-cyber-primary/20 flex items-center justify-center">
                <FiUser className="text-cyber-primary" />
              </div>
              <span className="text-gray-300">{user?.username || 'Analyst'}</span>
              <button 
                onClick={logout}
                className="text-gray-400 hover:text-cyber-danger transition-colors"
              >
                <FiLogOut />
              </button>
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}