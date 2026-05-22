import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import Layout from './components/Layout'
import AuthGuard from './components/AuthGuard'
import Landing from './pages/Landing'
import Dashboard from './pages/Dashboard'
import Incidents from './pages/Incidents'
import SIEM from './pages/SIEM'
import NetworkMonitor from './pages/NetworkMonitor'
import Vulnerabilities from './pages/Vulnerabilities'
import ThreatIntel from './pages/ThreatIntel'
import Alerts from './pages/Alerts'
import Playbooks from './pages/Playbooks'
import Reports from './pages/Reports'
import Settings from './pages/Settings'
import SystemStatus from './pages/SystemStatus'
import ActivityLog from './pages/ActivityLog'
import Containers from './pages/Containers'
import UserManagement from './pages/UserManagement'
import Automation from './pages/Automation'
import Hunting from './pages/Hunting'
import Forensics from './pages/Forensics'
import NewsIntel from './pages/NewsIntel'
import NetworkGraph from './pages/NetworkGraph'
import AnomalyDetection from './pages/AnomalyDetection'
import ThreatQA from './pages/ThreatQA'
import AgentActivity from './pages/AgentActivity'

function App() {
  return (
    <BrowserRouter>
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: '#1a1a2e',
            color: '#e0e0e0',
            border: '1px solid #00ff88',
          },
        }}
      />
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route element={<AuthGuard><Layout /></AuthGuard>}>
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/siem" element={<SIEM />} />
          <Route path="/network" element={<NetworkMonitor />} />
          <Route path="/vulnerabilities" element={<Vulnerabilities />} />
          <Route path="/threat-intel" element={<ThreatIntel />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/automation" element={<Automation />} />
          <Route path="/playbooks" element={<Playbooks />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/system-status" element={<SystemStatus />} />
          <Route path="/activity-log" element={<ActivityLog />} />
          <Route path="/containers" element={<Containers />} />
          <Route path="/users" element={<UserManagement />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/hunting" element={<Hunting />} />
          <Route path="/forensics" element={<Forensics />} />
          <Route path="/news" element={<NewsIntel />} />
          <Route path="/network-graph" element={<NetworkGraph />} />
          <Route path="/anomaly" element={<AnomalyDetection />} />
          <Route path="/threat-qa" element={<ThreatQA />} />
          <Route path="/agent-activity" element={<AgentActivity />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
