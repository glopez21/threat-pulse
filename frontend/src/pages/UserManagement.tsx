import { useState } from 'react'
import { FiUser, FiUserPlus, FiShield, FiTrash2, FiEdit2, FiCheck } from 'react-icons/fi'

interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'analyst' | 'viewer'
  status: 'active' | 'inactive' | 'pending'
  lastLogin: string
  createdAt: string
}

const mockUsers: User[] = [
  { id: '1', username: 'admin', email: 'admin@threatpulse.io', role: 'admin', status: 'active', lastLogin: '2024-01-15 14:30', createdAt: '2024-01-01' },
  { id: '2', username: 'analyst1', email: 'analyst1@threatpulse.io', role: 'analyst', status: 'active', lastLogin: '2024-01-15 10:15', createdAt: '2024-01-05' },
  { id: '3', username: 'analyst2', email: 'analyst2@threatpulse.io', role: 'analyst', status: 'active', lastLogin: '2024-01-14 16:45', createdAt: '2024-01-08' },
  { id: '4', username: 'viewer1', email: 'viewer@threatpulse.io', role: 'viewer', status: 'inactive', lastLogin: '2024-01-10 09:00', createdAt: '2024-01-10' },
  { id: '5', username: 'newuser', email: 'new@threatpulse.io', role: 'viewer', status: 'pending', lastLogin: '-', createdAt: '2024-01-14' },
]

const roleColors = {
  admin: 'bg-cyber-danger/10 text-cyber-danger border-cyber-danger/20',
  analyst: 'bg-cyber-warning/10 text-cyber-warning border-cyber-warning/20',
  viewer: 'bg-cyber-secondary/10 text-cyber-secondary border-cyber-secondary/20',
}

const rolePermissions = {
  admin: ['View Dashboard', 'Manage Incidents', 'View SIEM', 'View Network', 'View Vulnerabilities', 'View Threat Intel', 'Manage Playbooks', 'View Reports', 'Manage Users', 'Manage Settings'],
  analyst: ['View Dashboard', 'Manage Incidents', 'View SIEM', 'View Network', 'View Vulnerabilities', 'View Threat Intel', 'Execute Playbooks', 'View Reports'],
  viewer: ['View Dashboard', 'View Incidents', 'View SIEM', 'View Network', 'View Vulnerabilities', 'View Threat Intel'],
}

const statusColors = {
  active: 'bg-cyber-primary/10 text-cyber-primary',
  inactive: 'bg-gray-500/10 text-gray-400',
  pending: 'bg-cyber-warning/10 text-cyber-warning',
}

export default function UserManagement() {
  const [users] = useState<User[]>(mockUsers)
  const [_selectedUser, setSelectedUser] = useState<User | null>(null)
  const [showAddModal, setShowAddModal] = useState(false)
  const [activeTab, setActiveTab] = useState<'users' | 'roles'>('users')

  const stats = {
    total: users.length,
    active: users.filter(u => u.status === 'active').length,
    admin: users.filter(u => u.role === 'admin').length,
    analyst: users.filter(u => u.role === 'analyst').length,
    viewer: users.filter(u => u.role === 'viewer').length,
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">User Management</h1>
          <p className="text-gray-400 text-sm mt-1">Manage users, roles and permissions</p>
        </div>
        <button
          onClick={() => setShowAddModal(true)}
          className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
        >
          <FiUserPlus />
          <span>Add User</span>
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiUser className="text-cyber-primary" />
            </div>
            <div>
              <p className="text-2xl font-bold text-gray-100">{stats.total}</p>
              <p className="text-gray-400 text-sm">Total Users</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
              <FiCheck className="text-cyber-primary" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-primary">{stats.active}</p>
              <p className="text-gray-400 text-sm">Active</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-danger/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-danger/20 flex items-center justify-center">
              <FiShield className="text-cyber-danger" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-danger">{stats.admin}</p>
              <p className="text-gray-400 text-sm">Admins</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-warning/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-warning/20 flex items-center justify-center">
              <FiShield className="text-cyber-warning" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-warning">{stats.analyst}</p>
              <p className="text-gray-400 text-sm">Analysts</p>
            </div>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-secondary/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-cyber-secondary/20 flex items-center justify-center">
              <FiShield className="text-cyber-secondary" />
            </div>
            <div>
              <p className="text-2xl font-bold text-cyber-secondary">{stats.viewer}</p>
              <p className="text-gray-400 text-sm">Viewers</p>
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 bg-cyber-darker p-1 rounded-lg border border-cyber-primary/10 w-fit">
        <button
          onClick={() => setActiveTab('users')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'users' 
              ? 'bg-cyber-primary text-cyber-dark' 
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          <FiUser className="inline mr-2" />
          Users
        </button>
        <button
          onClick={() => setActiveTab('roles')}
          className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            activeTab === 'roles' 
              ? 'bg-cyber-primary text-cyber-dark' 
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          <FiShield className="inline mr-2" />
          Roles & Permissions
        </button>
      </div>

      {activeTab === 'users' ? (
        /* Users Tab */
        <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
          <table className="w-full">
            <thead className="bg-cyber-primary/5 border-b border-cyber-primary/10">
              <tr>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">User</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Role</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Status</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Last Login</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Created</th>
                <th className="text-left p-4 text-gray-400 font-medium text-sm">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-primary/10">
              {users.map((user) => (
                <tr key={user.id} className="hover:bg-cyber-primary/5">
                  <td className="p-4">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-full bg-cyber-primary/20 flex items-center justify-center">
                        <FiUser className="text-cyber-primary text-sm" />
                      </div>
                      <div>
                        <p className="text-gray-200 font-medium">{user.username}</p>
                        <p className="text-gray-500 text-sm">{user.email}</p>
                      </div>
                    </div>
                  </td>
                  <td className="p-4">
                    <span className={`px-3 py-1 rounded-full text-xs border capitalize ${roleColors[user.role]}`}>
                      {user.role}
                    </span>
                  </td>
                  <td className="p-4">
                    <span className={`px-3 py-1 rounded-full text-xs capitalize ${statusColors[user.status]}`}>
                      {user.status}
                    </span>
                  </td>
                  <td className="p-4 text-gray-400 text-sm">{user.lastLogin}</td>
                  <td className="p-4 text-gray-400 text-sm">{user.createdAt}</td>
                  <td className="p-4">
                    <div className="flex gap-2">
                      <button 
                        onClick={() => setSelectedUser(user)}
                        className="p-2 text-gray-400 hover:text-cyber-primary hover:bg-cyber-primary/10 rounded"
                        title="Edit"
                      >
                        <FiEdit2 />
                      </button>
                      <button 
                        className="p-2 text-gray-400 hover:text-cyber-danger hover:bg-cyber-danger/10 rounded"
                        title="Delete"
                      >
                        <FiTrash2 />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        /* Roles & Permissions Tab */
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {(['admin', 'analyst', 'viewer'] as const).map((role) => (
            <div key={role} className="bg-cyber-darker rounded-lg border border-cyber-primary/10 p-4">
              <div className="flex items-center gap-3 mb-4">
                <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
                  role === 'admin' ? 'bg-cyber-danger/20' :
                  role === 'analyst' ? 'bg-cyber-warning/20' :
                  'bg-cyber-secondary/20'
                }`}>
                  <FiShield className={`${
                    role === 'admin' ? 'text-cyber-danger' :
                    role === 'analyst' ? 'text-cyber-warning' :
                    'text-cyber-secondary'
                  }`} />
                </div>
                <div>
                  <h3 className="font-semibold text-gray-200 capitalize">{role}</h3>
                  <p className="text-gray-500 text-sm">{users.filter(u => u.role === role).length} users</p>
                </div>
              </div>
              <div className="space-y-2">
                <h4 className="text-sm font-medium text-gray-400">Permissions:</h4>
                {rolePermissions[role].map((perm, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-sm">
                    <FiCheck className="text-cyber-primary" />
                    <span className="text-gray-300">{perm}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Add User Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setShowAddModal(false)}>
          <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-cyber-primary/10">
              <h2 className="text-xl font-bold text-gray-100">Add New User</h2>
            </div>
            
            <form className="p-6 space-y-4">
              <div>
                <label className="block text-gray-400 text-sm mb-2">Username</label>
                <input
                  type="text"
                  placeholder="johndoe"
                  className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
                />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-2">Email</label>
                <input
                  type="email"
                  placeholder="john@company.com"
                  className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 placeholder-gray-500 focus:outline-none focus:border-cyber-primary"
                />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-2">Role</label>
                <select className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary">
                  <option value="viewer">Viewer</option>
                  <option value="analyst">Analyst</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-2">Send Invite</label>
                <div className="flex items-center gap-2">
                  <input type="checkbox" className="w-4 h-4" defaultChecked />
                  <span className="text-gray-300 text-sm">Send invitation email</span>
                </div>
              </div>
            </form>

            <div className="p-4 border-t border-cyber-primary/10 flex justify-end gap-3">
              <button onClick={() => setShowAddModal(false)} className="px-4 py-2 text-gray-400 hover:text-gray-200">
                Cancel
              </button>
              <button onClick={() => setShowAddModal(false)} className="px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80">
                Add User
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}