/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_URL: string
  readonly VITE_AUTH_URL: string
  readonly VITE_SIEM_URL: string
  readonly VITE_NETWORK_URL: string
  readonly VITE_INCIDENT_URL: string
  readonly VITE_VULN_URL: string
  readonly VITE_ORCHESTRATOR_URL: string
  readonly VITE_THREATINTEL_URL: string
  readonly VITE_GRAFANA_URL: string
  readonly VITE_CORRELATION_URL: string
  readonly VITE_ENRICHMENT_URL: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}