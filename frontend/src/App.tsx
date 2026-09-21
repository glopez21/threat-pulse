import { Suspense, lazy } from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import Layout from './components/Layout'
import AuthGuard from './components/AuthGuard'
import ErrorBoundary from './components/ErrorBoundary'
import Landing from './pages/Landing'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const SIEM = lazy(() => import('./pages/SIEM'))
const NetworkMonitor = lazy(() => import('./pages/NetworkMonitor'))
const Vulnerabilities = lazy(() => import('./pages/Vulnerabilities'))
const ThreatIntel = lazy(() => import('./pages/ThreatIntel'))
const Alerts = lazy(() => import('./pages/Alerts'))
const Playbooks = lazy(() => import('./pages/Playbooks'))
const Settings = lazy(() => import('./pages/Settings'))
const SystemStatus = lazy(() => import('./pages/SystemStatus'))
const ActivityLog = lazy(() => import('./pages/ActivityLog'))
const UserManagement = lazy(() => import('./pages/UserManagement'))
const Automation = lazy(() => import('./pages/Automation'))
const NewsIntel = lazy(() => import('./pages/NewsIntel'))
const AnomalyDetection = lazy(() => import('./pages/AnomalyDetection'))
const Reports = lazy(() => import('./pages/Reports'))

function PageLoader() {
  return (
    <div className="flex h-[60vh] items-center justify-center">
      <div className="animate-pulse text-[#00ff88]">Loading…</div>
    </div>
  )
}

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
          <Route path="/siem" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><SIEM /></Suspense></ErrorBoundary>} />
          <Route path="/network" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><NetworkMonitor /></Suspense></ErrorBoundary>} />
          <Route path="/vulnerabilities" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Vulnerabilities /></Suspense></ErrorBoundary>} />
          <Route path="/threat-intel" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><ThreatIntel /></Suspense></ErrorBoundary>} />
          <Route path="/alerts" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Alerts /></Suspense></ErrorBoundary>} />
          <Route path="/automation" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Automation /></Suspense></ErrorBoundary>} />
          <Route path="/playbooks" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Playbooks /></Suspense></ErrorBoundary>} />
          <Route path="/system-status" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><SystemStatus /></Suspense></ErrorBoundary>} />
          <Route path="/activity-log" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><ActivityLog /></Suspense></ErrorBoundary>} />
          <Route path="/users" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><UserManagement /></Suspense></ErrorBoundary>} />
          <Route path="/settings" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Settings /></Suspense></ErrorBoundary>} />
          <Route path="/dashboard" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Dashboard /></Suspense></ErrorBoundary>} />
          <Route path="/news" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><NewsIntel /></Suspense></ErrorBoundary>} />
          <Route path="/anomaly" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><AnomalyDetection /></Suspense></ErrorBoundary>} />
          <Route path="/reports" element={<ErrorBoundary><Suspense fallback={<PageLoader />}><Reports /></Suspense></ErrorBoundary>} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
