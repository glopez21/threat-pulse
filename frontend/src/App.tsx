import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import Layout from './components/Layout'
import AuthGuard from './components/AuthGuard'
import ErrorBoundary from './components/ErrorBoundary'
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
import Agents from './pages/Agents'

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
          <Route path="/incidents" element={<ErrorBoundary><Incidents /></ErrorBoundary>} />
          <Route path="/siem" element={<ErrorBoundary><SIEM /></ErrorBoundary>} />
          <Route path="/network" element={<ErrorBoundary><NetworkMonitor /></ErrorBoundary>} />
          <Route path="/vulnerabilities" element={<ErrorBoundary><Vulnerabilities /></ErrorBoundary>} />
          <Route path="/threat-intel" element={<ErrorBoundary><ThreatIntel /></ErrorBoundary>} />
          <Route path="/alerts" element={<ErrorBoundary><Alerts /></ErrorBoundary>} />
          <Route path="/automation" element={<ErrorBoundary><Automation /></ErrorBoundary>} />
          <Route path="/playbooks" element={<ErrorBoundary><Playbooks /></ErrorBoundary>} />
          <Route path="/reports" element={<ErrorBoundary><Reports /></ErrorBoundary>} />
          <Route path="/system-status" element={<ErrorBoundary><SystemStatus /></ErrorBoundary>} />
          <Route path="/activity-log" element={<ErrorBoundary><ActivityLog /></ErrorBoundary>} />
          <Route path="/containers" element={<ErrorBoundary><Containers /></ErrorBoundary>} />
          <Route path="/users" element={<ErrorBoundary><UserManagement /></ErrorBoundary>} />
          <Route path="/settings" element={<ErrorBoundary><Settings /></ErrorBoundary>} />
          <Route path="/dashboard" element={<ErrorBoundary><Dashboard /></ErrorBoundary>} />
          <Route path="/hunting" element={<ErrorBoundary><Hunting /></ErrorBoundary>} />
          <Route path="/forensics" element={<ErrorBoundary><Forensics /></ErrorBoundary>} />
          <Route path="/news" element={<ErrorBoundary><NewsIntel /></ErrorBoundary>} />
          <Route path="/network-graph" element={<ErrorBoundary><NetworkGraph /></ErrorBoundary>} />
          <Route path="/anomaly" element={<ErrorBoundary><AnomalyDetection /></ErrorBoundary>} />
          <Route path="/threat-qa" element={<ErrorBoundary><ThreatQA /></ErrorBoundary>} />
          <Route path="/agent-activity" element={<ErrorBoundary><AgentActivity /></ErrorBoundary>} />
          <Route path="/agents" element={<ErrorBoundary><Agents /></ErrorBoundary>} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
