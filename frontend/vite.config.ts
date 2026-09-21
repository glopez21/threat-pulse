import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          'react-vendor': ['react', 'react-dom', 'react-router-dom', '@tanstack/react-query', 'zustand'],
        },
      },
    },
  },
  server: {
    port: 3000,
    host: true,
    proxy: {
      '/api/auth': {
        target: 'http://auth-service:8000',
        changeOrigin: true,
      },
      '/api/siem': {
        target: 'http://siem-app:8000',
        changeOrigin: true,
      },
      '/api/incidents': {
        target: 'http://incident-response:8000',
        changeOrigin: true,
      },
      '/api/network': {
        target: 'http://network-monitor:8000',
        changeOrigin: true,
      },
      '/api/vuln': {
        target: 'http://vuln-scanner:8000',
        changeOrigin: true,
      },
      '/api/orchestrator': {
        target: 'http://security-orchestrator:8000',
        changeOrigin: true,
      },
      '/api/threatintel': {
        target: 'http://threat-intel:8000',
        changeOrigin: true,
      },
      '/api/correlation': {
        target: 'http://correlation-service:8000',
        changeOrigin: true,
      },
      '/api/enrichment': {
        target: 'http://correlation-service:8000',
        changeOrigin: true,
      },
      '/api/alerting': {
        target: 'http://alerting-service:8000',
        changeOrigin: true,
      },
    },
  },
})