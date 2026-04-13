/**
 * Main Application Component
 * 
 * This is the root component that sets up:
 * 1. Client-side routing with React Router
 * 2. Toast notifications for user feedback
 * 3. Protected routes that require authentication
 * 
 * Route Structure:
 * - /login - Public route for authentication
 * - / - Protected layout with nested routes
 *   - /incidents - Security incident management
 *   - /siem - SIEM log viewer
 *   - /network - Network monitoring dashboard
 *   - /vulnerabilities - Vulnerability scanner results
 *   - /threat-intel - Threat intelligence feeds
 *   - /playbooks - Incident response playbooks
 *   - /reports - Security reports
 *   - /settings - Application settings
 */

import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import Incidents from './pages/Incidents'
import SIEM from './pages/SIEM'
import NetworkMonitor from './pages/NetworkMonitor'
import Vulnerabilities from './pages/Vulnerabilities'
import ThreatIntel from './pages/ThreatIntel'
import Playbooks from './pages/Playbooks'
import Reports from './pages/Reports'
import Settings from './pages/Settings'
import SystemStatus from './pages/SystemStatus'
import ActivityLog from './pages/ActivityLog'
import Containers from './pages/Containers'
import UserManagement from './pages/UserManagement'
import Login from './pages/Login'

/**
 * App Component
 * 
 * The root component that wraps the entire application.
 * It sets up:
 * 
 * 1. BrowserRouter - Handles URL navigation
 * 2. Toaster - Displays toast notifications (success/error messages)
 * 3. Routes - Defines all application routes
 * 
 * Protected Routes:
 * The Layout component acts as a wrapper for protected routes.
 * It includes the sidebar navigation and authentication check.
 * 
 * Public Routes:
 * Login page is public and redirects to dashboard on success.
 * 
 * Wildcard Route:
 * Any unmatched route redirects to the dashboard (Navigate to="/")
 */
function App() {
  return (
    <BrowserRouter>
      {/* Toast notification configuration
          - position: top-right corner
          - Dark theme styling with green border (cyber aesthetic)
      */}
      <Toaster 
        position="top-right" 
        toastOptions={{
          style: {
            background: '#1a1a2e',      // Dark background
            color: '#e0e0e0',            // Light text
            border: '1px solid #00ff88', // Green border (cyber theme)
          },
        }} 
      />
      {/* Route Definitions */}
      <Routes>
        {/* Public Route - Login page (no authentication required) */}
        <Route path="/login" element={<Login />} />
        
        {/* Protected Routes - Wrapped in Layout which includes auth check */}
        <Route path="/" element={<Layout />}>
          {/* Default route - Dashboard with overview */}
          <Route index element={<Dashboard />} />
          
          {/* Security Incidents - Create, view, manage incidents */}
          <Route path="incidents" element={<Incidents />} />
          
          {/* SIEM Logs - Search and analyze security logs */}
          <Route path="siem" element={<SIEM />} />
          
          {/* Network Monitor - Real-time traffic analysis */}
          <Route path="network" element={<NetworkMonitor />} />
          
          {/* Vulnerabilities - Scan results and CVE tracking */}
          <Route path="vulnerabilities" element={<Vulnerabilities />} />
          
          {/* Threat Intel - IOC feeds and threat data */}
          <Route path="threat-intel" element={<ThreatIntel />} />
          
          {/* Playbooks - Automated response procedures */}
          <Route path="playbooks" element={<Playbooks />} />
          
          {/* Reports - Security reports and exports */}
          <Route path="reports" element={<Reports />} />
          
          {/* System Status - Platform health and services */}
          <Route path="system-status" element={<SystemStatus />} />
          
          {/* Activity Log - Audit trail of all actions */}
          <Route path="activity-log" element={<ActivityLog />} />
          
          {/* Containers - Docker container management */}
          <Route path="containers" element={<Containers />} />
          
          {/* User Management - Users, roles and permissions */}
          <Route path="users" element={<UserManagement />} />
          
          {/* Settings - Application configuration */}
          <Route path="settings" element={<Settings />} />
        </Route>
        
        {/* Catch-all route - Redirect unknown URLs to dashboard */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App