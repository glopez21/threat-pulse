import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiUser, FiUserPlus, FiShield, FiTrash2, FiEdit2, FiCheck, FiRefreshCw } from 'react-icons/fi'
import api from '../lib/api'
import toast from 'react-hot-toast'
import { useAuthStore } from '../stores/auth'

interface User {
  id: number
  username: string
  email: string
  role: string
  is_active: boolean
  created_at?: string
  last_login?: string
}

const roleColors: Record<string, string> = {
  admin: 'bg-red-500/10 text-red-400 border-red-500/20',
  analyst: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
  viewer: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
}

export default function UserManagement() {
  const queryClient = useQueryClient()
  const currentUser = useAuthStore((s) => s.user)
  const [showAddModal, setShowAddModal] = useState(false)
  const [editingUser, setEditingUser] = useState<User | null>(null)
  const [newUsername, setNewUsername] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState('analyst')
  const [editEmail, setEditEmail] = useState('')
  const [editRole, setEditRole] = useState('')
  const [editActive, setEditActive] = useState(true)
  const [editPassword, setEditPassword] = useState('')

  const { data: users = [], isLoading } = useQuery<User[]>({
    queryKey: ['users'],
    queryFn: async () => {
      const res = await api.get('/api/auth/users')
      return res.data
    },
  })

  const addUser = useMutation({
    mutationFn: async (data: { username: string; email: string; password: string; role: string }) => {
      const res = await api.post('/api/auth/register', data)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      toast.success('User created')
      setShowAddModal(false)
      setNewUsername('')
      setNewEmail('')
      setNewPassword('')
      setNewRole('analyst')
    },
    onError: () => toast.error('Failed to create user'),
  })

  const updateUser = useMutation({
    mutationFn: async ({ id, data }: { id: number; data: Record<string, unknown> }) => {
      const res = await api.patch(`/api/auth/users/${id}`, data)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      toast.success('User updated')
      setEditingUser(null)
    },
    onError: () => toast.error('Failed to update user'),
  })

  const deleteUser = useMutation({
    mutationFn: async (id: number) => {
      await api.delete(`/api/auth/users/${id}`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      toast.success('User deleted')
    },
    onError: () => toast.error('Failed to delete user'),
  })

  const openEdit = (user: User) => {
    setEditingUser(user)
    setEditEmail(user.email)
    setEditRole(user.role)
    setEditActive(user.is_active)
    setEditPassword('')
  }

  const stats = {
    total: users.length,
    active: users.filter((u) => u.is_active).length,
    admins: users.filter((u) => u.role === 'admin').length,
    analysts: users.filter((u) => u.role === 'analyst').length,
    viewers: users.filter((u) => u.role === 'viewer').length,
  }

  if (isLoading) {
    return <div className="text-gray-500 text-center py-8">Loading users...</div>
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">User Management</h1>
          <p className="text-gray-400 text-sm mt-1">Manage users, roles and permissions</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => queryClient.invalidateQueries({ queryKey: ['users'] })} className="flex items-center gap-2 px-3 py-2 text-gray-400 hover:text-gray-200 border border-gray-700 rounded-lg">
            <FiRefreshCw className="text-sm" />
          </button>
          <button onClick={() => setShowAddModal(true)} className="flex items-center gap-2 px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium hover:bg-[#00ff88]/80">
            <FiUserPlus />
            Add User
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {[
          { label: 'Total', value: stats.total, icon: FiUser, color: 'text-[#00ff88]' },
          { label: 'Active', value: stats.active, icon: FiCheck, color: 'text-green-400' },
          { label: 'Admins', value: stats.admins, icon: FiShield, color: 'text-red-400' },
          { label: 'Analysts', value: stats.analysts, icon: FiShield, color: 'text-yellow-400' },
          { label: 'Viewers', value: stats.viewers, icon: FiShield, color: 'text-cyan-400' },
        ].map((s) => (
          <div key={s.label} className="bg-[#050508] border border-gray-800 rounded-lg p-4">
            <div className="flex items-center gap-3">
              <s.icon className={`text-xl ${s.color}`} />
              <div>
                <p className={`text-xl font-bold ${s.color}`}>{s.value}</p>
                <p className="text-gray-500 text-sm">{s.label}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="bg-[#050508] border border-gray-800 rounded-lg overflow-hidden">
        <table className="w-full">
          <thead className="bg-[#00ff88]/5 border-b border-gray-800">
            <tr>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">User</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Role</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Status</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Last Login</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Created</th>
              <th className="text-left p-4 text-gray-400 font-medium text-sm">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800/50">
            {users.map((user) => (
              <tr key={user.id} className="hover:bg-[#00ff88]/5">
                <td className="p-4">
                  <div className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-full bg-[#00ff88]/10 flex items-center justify-center">
                      <FiUser className="text-[#00ff88] text-sm" />
                    </div>
                    <div>
                      <p className="text-gray-200 font-medium">{user.username}</p>
                      <p className="text-gray-500 text-sm">{user.email}</p>
                    </div>
                  </div>
                </td>
                <td className="p-4">
                  <span className={`px-3 py-1 rounded-full text-xs border capitalize ${roleColors[user.role] || 'bg-gray-500/10 text-gray-400 border-gray-500/20'}`}>
                    {user.role}
                  </span>
                </td>
                <td className="p-4">
                  <span className={`px-3 py-1 rounded-full text-xs capitalize ${user.is_active ? 'bg-green-500/10 text-green-400' : 'bg-gray-500/10 text-gray-500'}`}>
                    {user.is_active ? 'Active' : 'Inactive'}
                  </span>
                </td>
                <td className="p-4 text-gray-400 text-sm">{user.last_login ? new Date(user.last_login).toLocaleDateString() : '—'}</td>
                <td className="p-4 text-gray-400 text-sm">{user.created_at ? new Date(user.created_at).toLocaleDateString() : '—'}</td>
                <td className="p-4">
                  <div className="flex gap-2">
                    <button onClick={() => openEdit(user)} className="p-2 text-gray-400 hover:text-[#00ff88] hover:bg-[#00ff88]/10 rounded" title="Edit">
                      <FiEdit2 />
                    </button>
                    {currentUser?.id !== user.id && (
                      <button onClick={() => { if (confirm(`Delete ${user.username}?`)) deleteUser.mutate(user.id) }} className="p-2 text-gray-400 hover:text-red-400 hover:bg-red-500/10 rounded" title="Delete">
                        <FiTrash2 />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Add User Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setShowAddModal(false)}>
          <div className="bg-[#050508] border border-[#00ff88]/10 rounded-lg w-full max-w-md" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-gray-800">
              <h2 className="text-xl font-bold text-gray-100">Add New User</h2>
            </div>
            <form onSubmit={(e) => { e.preventDefault(); addUser.mutate({ username: newUsername, email: newEmail, password: newPassword, role: newRole }) }} className="p-6 space-y-4">
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Username</label>
                <input type="text" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50" placeholder="johndoe" />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Email</label>
                <input type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} required className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50" placeholder="john@company.com" />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Password</label>
                <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50" placeholder="Initial password" />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Role</label>
                <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50">
                  <option value="viewer">Viewer</option>
                  <option value="analyst">Analyst</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowAddModal(false)} className="px-4 py-2 text-gray-400 hover:text-gray-200">Cancel</button>
                <button type="submit" disabled={addUser.isPending} className="px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium disabled:opacity-50 hover:bg-[#00ff88]/80">
                  {addUser.isPending ? 'Creating...' : 'Create User'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit User Modal */}
      {editingUser && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setEditingUser(null)}>
          <div className="bg-[#050508] border border-[#00ff88]/10 rounded-lg w-full max-w-md" onClick={(e) => e.stopPropagation()}>
            <div className="p-6 border-b border-gray-800">
              <h2 className="text-xl font-bold text-gray-100">Edit User: {editingUser.username}</h2>
            </div>
            <form onSubmit={(e) => {
              e.preventDefault()
              const data: Record<string, unknown> = { email: editEmail, role: editRole, is_active: editActive }
              if (editPassword) data.password = editPassword
              updateUser.mutate({ id: editingUser.id, data })
            }} className="p-6 space-y-4">
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Email</label>
                <input type="email" value={editEmail} onChange={(e) => setEditEmail(e.target.value)} required className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50" />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">Role</label>
                <select value={editRole} onChange={(e) => setEditRole(e.target.value)} className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50">
                  <option value="viewer">Viewer</option>
                  <option value="analyst">Analyst</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-1.5">New Password <span className="text-gray-600">(leave blank to keep current)</span></label>
                <input type="password" value={editPassword} onChange={(e) => setEditPassword(e.target.value)} className="w-full bg-[#0a0a0f] border border-gray-700 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-[#00ff88]/50" placeholder="New password" />
              </div>
              <div className="flex items-center gap-2">
                <input type="checkbox" id="active" checked={editActive} onChange={(e) => setEditActive(e.target.checked)} className="w-4 h-4 rounded border-gray-700 bg-[#0a0a0f]" />
                <label htmlFor="active" className="text-gray-300 text-sm">Active</label>
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setEditingUser(null)} className="px-4 py-2 text-gray-400 hover:text-gray-200">Cancel</button>
                <button type="submit" disabled={updateUser.isPending} className="px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg font-medium disabled:opacity-50 hover:bg-[#00ff88]/80">
                  {updateUser.isPending ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}