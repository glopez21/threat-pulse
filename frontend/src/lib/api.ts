/**
 * API Client Configuration
 * 
 * This module sets up Axios (HTTP client) with:
 * 1. Base URL configuration from environment variables
 * 2. Request interceptor for authentication
 * 3. Response interceptor for error handling
 * 
 * Also provides GraphQL client for flexible queries.
 * 
 * Axios is used instead of fetch because:
 * - Automatic JSON parsing
 * - Request/response interceptors
 * - Better error handling
 * - Request cancellation
 * - Timeout support
 */

import axios from 'axios'

/**
 * GraphQL Client
 * 
 * Provides a simple GraphQL query interface.
 * Use for flexible dashboard queries and complex data fetching.
 * 
 * Features:
 * - Query and mutation support
 * - Variables support
 * - Type-safe responses
 * 
 * Example:
 * ```ts
 * const result = await graphql(`
 *   query GetIncidents($severity: String) {
 *     incidents(severity: $severity) {
 *       id, title, severity
 *     }
 *   }
 * `, { severity: 'critical' })
 * ```
 */

export async function graphql<T = unknown>(
  query: string,
  variables?: Record<string, unknown>,
  operationName?: string
): Promise<T> {
  const response = await api.post('/api/graphql', {
    query,
    variables,
    operationName,
  })
  const data = response.data
  
  if (data.errors?.length) {
    throw new Error(data.errors[0].message)
  }
  
  return data.data
}

/**
 * Build GraphQL query string
 * 
 * Helper to build queries with proper formatting.
 */
export function gql(strings: TemplateStringsArray, ...args: unknown[]): string {
  return strings.reduce((result, str, i) => {
    return result + str + (args[i] ?? '')
  }, '')
}

/**
 * Predefined Dashboard Queries
 * 
 * Common queries for dashboards.
 */
export const DASHBOARD_QUERIES = {
  incidents: `
    query Incidents($status: String, $severity: String, $limit: Int) {
      incidents(status: $status, severity: $severity, limit: $limit) {
        id, title, severity, status, created_at
      }
    }
  `,
  
  alerts: `
    query Alerts($hours: Int, $severity: String) {
      alerts(hours: $hours, severity: $severity) {
        id, title, severity, timestamp, source
      }
    }
  `,
  
  threatIntel: `
    query ThreatIntel($type: String, $limit: Int) {
      threatIntel(type: $type, limit: $limit) {
        value, type, threat_level, confidence, source
      }
    }
  `,
  
  networkStats: `
    query NetworkStats {
      networkStats {
        connections, bytes_in, bytes_out, anomalies
      }
    }
  `,
  
  vulnSummary: `
    query VulnSummary {
      vulnSummary {
        critical, high, medium, low
      }
    }
  `,
}

/**
 * Base URL for API requests
 * 
 * Uses Vite environment variable (VITE_API_URL) or defaults to empty string
 * (which uses the same origin as the frontend)
 * 
 * Environment variables are prefixed with VITE_ in Vite projects
 * and accessed via import.meta.env
 */
const API_BASE = import.meta.env.VITE_API_URL || ''

/**
 * Create Axios instance with default configuration
 * 
 * This instance is used throughout the application for all API calls.
 * Benefits of creating an instance:
 * - Consistent configuration across all requests
 * - Centralized interceptors
 * - Easy to modify base URL for different environments
 */
export const api = axios.create({
  baseURL: API_BASE, // All requests will be relative to this URL
  headers: {
    'Content-Type': 'application/json', // Send JSON data by default
  },
})

/**
 * Request Interceptor - Add Authentication Token
 * 
 * This interceptor runs before every request is sent.
 * It automatically adds the JWT authentication token from localStorage
 * to the Authorization header.
 * 
 * How it works:
 * 1. Retrieves the token from localStorage (stored on login)
 * 2. If token exists, adds it as a Bearer token in the header
 * 3. Returns the modified config to continue the request
 * 
 * Bearer Token Format:
 * Authorization: Bearer <jwt_token>
 * 
 * The server validates this token on protected routes.
 */
api.interceptors.request.use((config) => {
  // Try to get the auth token from localStorage
  const token = localStorage.getItem('token')
  
  // If token exists, add it to the Authorization header
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  
  // Return the modified config (must return for request to continue)
  return config
})

/**
 * Response Interceptor - Handle Errors Globally
 * 
 * This interceptor runs after each response is received.
 * It handles errors globally, particularly authentication errors.
 * 
 * Two parameters:
 * - onSuccess: Called for successful responses (status 2xx)
 * - onError: Called for failed responses (status 4xx, 5xx)
 * 
 * Current behavior:
 * - 401 (Unauthorized): Token expired or invalid
 *   - Remove token from localStorage
 *   - Redirect to login page
 * - Other errors: Pass through to component error handlers
 * 
 * This centralized handling means:
 * - User doesn't need to manually check auth on every request
 * - Consistent error handling across the app
 * - Automatic redirect when session expires
 */
api.interceptors.response.use(
  // Success handler - pass through unchanged
  (response) => response,
  
  // Error handler
  (error) => {
    if (error.response?.status === 401) {
      const authUrls = ['/api/auth/me', '/api/auth/login']
      const isAuthRequest = authUrls.some(url => error.config?.url?.includes(url))
      
      if (isAuthRequest) {
        localStorage.removeItem('token')
        window.location.href = '/'
      }
    }
    
    return Promise.reject(error)
  }
)

/**
 * Export the configured API instance
 * 
 * Usage in components:
 * ```tsx
 * import api from '@/lib/api'
 * 
 * // GET request
 * const response = await api.get('/api/incidents')
 * 
 * // POST request
 * const response = await api.post('/api/incidents', { title: 'New Incident' })
 * 
 * // With React Query
 * const { data } = useQuery({
 *   queryKey: ['incidents'],
 *   queryFn: () => api.get('/api/incidents').then(r => r.data)
 * })
* ```
  */
export default api

const CORRELATION_BASE = import.meta.env.VITE_CORRELATION_URL || '/api/correlation'
const ENRICHMENT_BASE = import.meta.env.VITE_ENRICHMENT_URL || '/api/enrichment'

export const correlationApi = axios.create({
  baseURL: CORRELATION_BASE,
  headers: { 'Content-Type': 'application/json' },
})
correlationApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
correlationApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

export const enrichmentApi = axios.create({
  baseURL: ENRICHMENT_BASE,
  headers: { 'Content-Type': 'application/json' },
})
enrichmentApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
enrichmentApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

const ALERTING_BASE = import.meta.env.VITE_ALERTING_URL || '/api/alerting'

export const alertingApi = axios.create({
  baseURL: ALERTING_BASE,
  headers: { 'Content-Type': 'application/json' },
})
alertingApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
alertingApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
  }
    return Promise.reject(error)
  }
)

const WAZUH_BASE = import.meta.env.VITE_WAZUH_URL || '/api/wazuh'

export const wazuhApi = axios.create({
  baseURL: WAZUH_BASE,
  headers: { 'Content-Type': 'application/json' },
})
wazuhApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

const AUTOMATION_BASE = import.meta.env.VITE_AUTOMATION_URL || '/api/automation'

export const orchestratorApi = axios.create({
  baseURL: import.meta.env.VITE_ORCHESTRATOR_URL || '/api/orchestrator',
  headers: { 'Content-Type': 'application/json' },
})
orchestratorApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
orchestratorApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

export const automationApi = axios.create({
  baseURL: AUTOMATION_BASE,
  headers: { 'Content-Type': 'application/json' },
})
automationApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
automationApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

const HUNTING_BASE = import.meta.env.VITE_HUNTING_URL || '/api/hunting'

export const huntingApi = axios.create({
  baseURL: HUNTING_BASE,
  headers: { 'Content-Type': 'application/json' },
})
huntingApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
huntingApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

const FORENSICS_BASE = import.meta.env.VITE_FORENSICS_URL || '/api/forensics'

export const forensicsApi = axios.create({
  baseURL: FORENSICS_BASE,
  headers: { 'Content-Type': 'application/json' },
})
forensicsApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
forensicsApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)

const NEWSINTEL_BASE = import.meta.env.VITE_NEWSINTEL_URL || '/api/newsintel'

export const newsIntelApi = axios.create({
  baseURL: NEWSINTEL_BASE,
  headers: { 'Content-Type': 'application/json' },
})
newsIntelApi.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})
newsIntelApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/'
    }
    return Promise.reject(error)
  }
)
