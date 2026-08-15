import { useState } from 'react'
import { Outlet, NavLink, useNavigate } from 'react-router-dom'
import { 
  FiShield, FiAlertTriangle, FiActivity, FiGlobe, 
  FiSearch, FiDatabase, FiBook, FiFileText, FiSettings,
  FiLogOut, FiUser, FiBell, FiGrid, FiZap, FiClipboard, FiBox, FiUsers,
  FiTarget, FiFolder, FiShare2, FiTrendingUp, FiMessageSquare, FiCpu,
} from 'react-icons/fi'
import { useAuthStore } from '../stores/auth'

export default function Layout() {
  const { user, logout } = useAuthStore()
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const navigate = useNavigate()

  const navItems = [
    { to: '/dashboard', label: 'Dashboard', icon: FiActivity },
    { to: '/system-status', label: 'System Status', icon: FiGrid },
    { to: '/containers', label: 'Containers', icon: FiBox },
    { to: '/activity-log', label: 'Activity Log', icon: FiClipboard },
    ...(user?.role === 'admin' ? [
      { to: '/users', label: 'Users', icon: FiUsers },
      { to: '/agents', label: 'Agents', icon: FiCpu },
    ] : []),
    { to: '/incidents', label: 'Incidents', icon: FiAlertTriangle },
    { to: '/siem', label: 'SIEM Logs', icon: FiDatabase },
    { to: '/network', label: 'Network', icon: FiGlobe },
    { to: '/vulnerabilities', label: 'Vulnerabilities', icon: FiSearch },
    { to: '/threat-intel', label: 'Threat Intel', icon: FiShield },
    { to: '/alerts', label: 'Alerts', icon: FiBell },
    { to: '/anomaly', label: 'Anomaly Detection', icon: FiTrendingUp },
    { to: '/agent-activity', label: 'SOC Agent', icon: FiCpu },
    { to: '/threat-qa', label: 'Threat Q&A', icon: FiMessageSquare },
    { to: '/automation', label: 'Automation', icon: FiZap },
    { to: '/playbooks', label: 'Playbooks', icon: FiBook },
    { to: '/hunting', label: 'Hunting', icon: FiTarget },
    { to: '/forensics', label: 'Forensics', icon: FiFolder },
    { to: '/network-graph', label: 'Network Graph', icon: FiShare2 },
    { to: '/news', label: 'News Intel', icon: FiGlobe },
    { to: '/reports', label: 'Reports', icon: FiFileText },
    { to: '/settings', label: 'Settings', icon: FiSettings },
  ]

  const handleLogout = () => {
    logout()
    navigate('/')
  }

  return (
    <div className="flex h-screen bg-cyber-dark">
      <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} bg-cyber-darker border-r border-cyber-primary/20 transition-all duration-300`}>
        <div className="flex items-center justify-between p-4 border-b border-cyber-primary/20">
          {sidebarOpen && (
            <div className="flex flex-col gap-1 mb-2">
              <div className="flex items-center gap-2">
                <svg width="28" height="28" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
                  <path d="M20 3L5 11v9c0 8.28 6.72 15 15 15s15-6.72 15-15v-9L20 3z" fill="#00ff88" fillOpacity="0.15"/>
                  <path d="M20 3L5 11v9c0 8.28 6.72 15 15 15s15-6.72 15-15v-9L20 3z" stroke="#00ff88" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                  <path d="M8 20h7l3 5 5-8 4 3 3 0" stroke="#00ff88" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" fill="none"/>
                  <circle cx="30" cy="20" r="1.5" fill="#00ff88"/>
                </svg>
                <span className="text-cyber-primary font-bold text-lg">ThreatPulse</span>
              </div>
              <span className="text-gray-500 text-[10px] ml-1 whitespace-nowrap">Real-time Threat Intel</span>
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
              end={to === '/dashboard'}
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

      <div className="flex-1 flex flex-col overflow-hidden">
        <header className="h-16 bg-cyber-darker border-b border-cyber-primary/20 flex items-center justify-between px-6">
          <div className="flex items-center gap-6">
          </div>
          <div className="flex items-center gap-4">
            <button className="relative text-gray-400 hover:text-cyber-primary transition-colors p-2">
              <FiBell className="text-xl" />
              <span className="absolute top-0 right-0 w-4 h-4 bg-cyber-danger rounded-full text-xs flex items-center justify-center text-white">
                3
              </span>
            </button>
            <div className="flex items-center gap-2 text-sm text-gray-400">
              <FiZap className="text-cyber-primary" />
              <span>System Healthy</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-full bg-cyber-primary/20 flex items-center justify-center">
                <FiUser className="text-cyber-primary" />
              </div>
              <span className="text-gray-300">{user?.username || 'Analyst'}</span>
              <span className={`px-2 py-0.5 rounded text-[10px] capitalize ${
                user?.role === 'admin' ? 'bg-red-500/20 text-red-400' :
                user?.role === 'analyst' ? 'bg-yellow-500/20 text-yellow-400' :
                'bg-cyan-500/20 text-cyan-400'
              }`}>{user?.role || ''}</span>
              <button 
                onClick={handleLogout}
                className="text-gray-400 hover:text-cyber-danger transition-colors ml-2"
                title="Sign out"
              >
                <FiLogOut />
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
