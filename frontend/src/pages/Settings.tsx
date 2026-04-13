import { useState } from 'react'
import { FiSave, FiUser, FiShield, FiBell, FiDatabase } from 'react-icons/fi'
import toast from 'react-hot-toast'

export default function Settings() {
  const [settings, setSettings] = useState({
    siteName: 'ThreatPulse',
    timezone: 'UTC',
    dataRetention: '90',
    alertEmail: 'security@example.com',
    slackWebhook: '',
    enableNotifications: true,
    enableAuditLog: true,
  })

  const handleSave = () => {
    toast.success('Settings saved successfully')
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-100">Settings</h1>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* General Settings */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-2 mb-4">
            <FiUser className="text-cyber-primary" />
            <h2 className="text-lg font-semibold text-gray-200">General</h2>
          </div>
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1">Site Name</label>
              <input
                type="text"
                value={settings.siteName}
                onChange={(e) => setSettings({ ...settings, siteName: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
            <div>
              <label className="block text-sm text-gray-400 mb-1">Timezone</label>
              <select
                value={settings.timezone}
                onChange={(e) => setSettings({ ...settings, timezone: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              >
                <option value="UTC">UTC</option>
                <option value="America/New_York">America/New_York</option>
                <option value="Europe/London">Europe/London</option>
                <option value="Asia/Tokyo">Asia/Tokyo</option>
              </select>
            </div>
          </div>
        </div>

        {/* Security Settings */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-2 mb-4">
            <FiShield className="text-cyber-primary" />
            <h2 className="text-lg font-semibold text-gray-200">Security</h2>
          </div>
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1">Data Retention (days)</label>
              <input
                type="number"
                value={settings.dataRetention}
                onChange={(e) => setSettings({ ...settings, dataRetention: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-300">Enable Audit Log</span>
              <button
                onClick={() => setSettings({ ...settings, enableAuditLog: !settings.enableAuditLog })}
                className={`w-12 h-6 rounded-full transition-colors ${
                  settings.enableAuditLog ? 'bg-cyber-primary' : 'bg-gray-600'
                }`}
              >
                <div className={`w-5 h-5 rounded-full bg-white transition-transform ${
                  settings.enableAuditLog ? 'translate-x-6' : 'translate-x-1'
                }`} />
              </button>
            </div>
          </div>
        </div>

        {/* Notifications */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-2 mb-4">
            <FiBell className="text-cyber-primary" />
            <h2 className="text-lg font-semibold text-gray-200">Notifications</h2>
          </div>
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1">Alert Email</label>
              <input
                type="email"
                value={settings.alertEmail}
                onChange={(e) => setSettings({ ...settings, alertEmail: e.target.value })}
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
            <div>
              <label className="block text-sm text-gray-400 mb-1">Slack Webhook</label>
              <input
                type="text"
                value={settings.slackWebhook}
                onChange={(e) => setSettings({ ...settings, slackWebhook: e.target.value })}
                placeholder="https://hooks.slack.com/..."
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-300">Enable Notifications</span>
              <button
                onClick={() => setSettings({ ...settings, enableNotifications: !settings.enableNotifications })}
                className={`w-12 h-6 rounded-full transition-colors ${
                  settings.enableNotifications ? 'bg-cyber-primary' : 'bg-gray-600'
                }`}
              >
                <div className={`w-5 h-5 rounded-full bg-white transition-transform ${
                  settings.enableNotifications ? 'translate-x-6' : 'translate-x-1'
                }`} />
              </button>
            </div>
          </div>
        </div>

        {/* Integrations */}
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10">
          <div className="flex items-center gap-2 mb-4">
            <FiDatabase className="text-cyber-primary" />
            <h2 className="text-lg font-semibold text-gray-200">Integrations</h2>
          </div>
          <div className="space-y-3">
            {[
              { name: 'MISP', status: 'Connected' },
              { name: 'VirusTotal', status: 'Not configured' },
              { name: 'TheHive', status: 'Connected' },
              { name: 'Cortex', status: 'Error' },
            ].map((integration) => (
              <div key={integration.name} className="flex items-center justify-between">
                <span className="text-gray-300">{integration.name}</span>
                <span className={`text-sm ${
                  integration.status === 'Connected' ? 'text-cyber-primary' :
                  integration.status === 'Error' ? 'text-cyber-danger' : 'text-gray-500'
                }`}>
                  {integration.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <button
        onClick={handleSave}
        className="flex items-center gap-2 px-6 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80"
      >
        <FiSave />
        <span>Save Settings</span>
      </button>
    </div>
  )
}