import { Navigate, useLocation } from 'react-router-dom'
import { useAuthStore } from '../stores/auth'

export default function AuthGuard({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated)
  const token = useAuthStore((s) => s.token)
  const location = useLocation()

  if (!isAuthenticated && !token) {
    return <Navigate to="/" state={{ from: location }} replace />
  }

  return <>{children}</>
}