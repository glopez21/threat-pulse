import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { FiShield, FiUser, FiLock } from 'react-icons/fi'
import { useAuthStore } from '../stores/auth'
import toast from 'react-hot-toast'
import api from '../lib/api'

export default function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const navigate = useNavigate()
  const { login } = useAuthStore()

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setLoading(true)
    try {
      const res = await api.post('/api/auth/login', { username, password })
      login(res.data.user, res.data.token)
      navigate('/')
    } catch {
      toast.error('Invalid credentials')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-cyber-dark">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="flex items-center justify-center gap-2 mb-4">
            <FiShield className="text-4xl text-cyber-primary" />
            <h1 className="text-3xl font-bold text-cyber-primary">ThreatPulse</h1>
          </div>
            <p className="text-gray-400">Real-time Threat Intelligence. Security Operations, Simplified.</p>
        </div>

        <form onSubmit={handleSubmit} className="bg-cyber-darker rounded-lg p-6 border border-cyber-primary/20">
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1">
                <FiUser className="inline mr-2" />
                Username
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
                placeholder="Enter username"
                required
              />
            </div>
            <div>
              <label className="block text-sm text-gray-400 mb-1">
                <FiLock className="inline mr-2" />
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-4 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 focus:outline-none focus:border-cyber-primary"
                placeholder="Enter password"
                required
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full py-2 bg-cyber-primary text-cyber-dark rounded-lg font-semibold hover:bg-cyber-primary/80 transition-colors disabled:opacity-50"
            >
              {loading ? 'Signing in...' : 'Sign In'}
            </button>
          </div>

          <div className="mt-4 text-center text-sm text-gray-500">
            <p>Demo credentials: admin / admin</p>
          </div>
        </form>
      </div>
    </div>
  )
}