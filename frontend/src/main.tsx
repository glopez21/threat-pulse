/**
 * Main Application Entry Point
 * 
 * This file sets up the root React component with all necessary providers:
 * - React Query for data fetching and caching
 * - The main App component
 * 
 * React Query (TanStack Query) is used for:
 * - Caching API responses
 * - Automatic refetching
 * - Loading and error states
 * - Optimistic updates
 */

import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import App from './App'
import './index.css'

/**
 * Create a QueryClient instance with default options
 * 
 * Configuration:
 * - refetchOnWindowFocus: false - Don'trefetch when user switches back to tab
 * - retry: 1 - Only retry failed requests once
 * 
 * These defaults help reduce unnecessary API calls while still
 * handling transient errors gracefully.
 */
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false, // Don'tauto-refetch on window focus
      retry: 1, // Retry failed requests once before showing error
      staleTime: 30_000, // Treat data as fresh for 30s to avoid duplicate refetches
      gcTime: 5 * 60_000, // Keep unused query data cached for 5 minutes
    },
  },
})

/**
 * Render the application
 * 
 * Structure:
 * - React.StrictMode: Development mode checks for potential problems
 * - QueryClientProvider: Provides React Query client to all components
 * - App: Main application component with routing
 */
ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  </React.StrictMode>,
)