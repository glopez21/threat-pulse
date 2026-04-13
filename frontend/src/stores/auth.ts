/**
 * Authentication State Management
 * 
 * This module uses Zustand for global state management.
 * Zustand is a lightweight alternative to Redux that:
 * - Has a simpler API
 * - Doesn't require providers/wrappers
 * - Supports persistence out of the box
 * - Has good TypeScript support
 * 
 * The auth store manages:
 * - User information (id, username, email, role)
 * - JWT authentication token
 * - Authentication status
 * - Login/logout actions
 */

import { create } from 'zustand'
import { persist } from 'zustand/middleware'

/**
 * User Interface
 * 
 * Represents an authenticated user in the system.
 * 
 * Properties:
 * - id: Unique identifier for the user
 * - username: Display name for login
 * - email: User's email address
 * - role: Permission level (determines what they can access)
 *   - admin: Full access to all features
 *   - analyst: Can manage incidents and view data
 *   - viewer: Read-only access
 */
interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'analyst' | 'viewer'
}

/**
 * Auth State Interface
 * 
 * Defines the shape of the authentication state store and its actions.
 * 
 * Using TypeScript interfaces ensures:
 * - Type safety throughout the app
 * - Autocomplete in IDE
 * - Compile-time error checking
 * 
 * State Properties:
 * - user: Current user object (null if not logged in)
 * - token: JWT token for API authentication (null if not logged in)
 * - isAuthenticated: Quick check for auth status
 * 
 * Actions:
 * - login: Store user info and token after successful login
 * - logout: Clear all auth state on logout
 */
interface AuthState {
  // State
  user: User | null          // Current user, null when logged out
  token: string | null       // JWT token for API calls
  isAuthenticated: boolean   // Convenience flag for UI conditional rendering
  
  // Actions
  login: (user: User, token: string) => void  // Set user and token
  logout: () => void                          // Clear auth state
}

/**
 * Auth Store Creation
 * 
 * create<AuthState>() - Creates a typed Zustand store
 * 
 * persist() - Middleware that saves state to localStorage
 * This means:
 * - State survives page refreshes
 * - User stays logged in between sessions
 * - Token is persisted for API calls
 * 
 * Why separate localStorage.setItem for token?
 * - The API interceptor needs access to the token
 * - It checks localStorage directly (not Zustand state)
 * - This ensures the interceptor can always get the token
 * 
 * Storage Key: 'auth-storage'
 * - This key is used in localStorage
 * - Can be changed to support multiple auth contexts
 */
export const useAuthStore = create<AuthState>()(
  // Wrap with persist middleware to save to localStorage
  persist(
    // Define the store implementation
    (set) => ({
      // Initial state - no user, no token, not authenticated
      user: null,
      token: null,
      isAuthenticated: false,
      
      /**
       * Login Action
       * 
       * Called after successful authentication.
       * 
       * @param user - User object from login API response
       * @param token - JWT token from login API response
       * 
       * Side Effects:
       * 1. Stores token in localStorage (for API interceptor)
       * 2. Updates Zustand state with user and token
       * 3. Sets isAuthenticated flag to true
       * 
       * The separate localStorage.setItem is necessary because:
       * - Zustand persist saves state as JSON
       * - API interceptor needs quick access to just the token
       * - Avoids parsing JSON on every API call
       */
      login: (user, token) => {
        // Store token separately for API interceptor access
        localStorage.setItem('token', token)
        
        // Update Zustand state
        set({ 
          user,              // Set current user
          token,             // Store token in state too
          isAuthenticated: true  // Update auth flag
        })
      },
      
      /**
       * Logout Action
       * 
       * Called when user logs out or token expires.
       * 
       * Side Effects:
       * 1. Removes token from localStorage
       * 2. Clears all auth state
       * 3. Resets isAuthenticated flag to false
       * 
       * This handles:
       * - Manual logout (user clicks logout button)
       * - Token expiration (401 response from API)
       * - Session timeout
       */
      logout: () => {
        // Remove token from localStorage
        localStorage.removeItem('token')
        
        // Clear all auth state
        set({ 
          user: null,           // No user
          token: null,          // No token
          isAuthenticated: false// Not authenticated
        })
      },
    }),
    {
      // Storage key for persisting state
      // This key is used in localStorage
      // State will be saved as: localStorage['auth-storage']
      name: 'auth-storage',
    }
  )
)

/**
 * Usage Example:
 * 
 * ```tsx
 * import { useAuthStore } from '@/stores/auth'
 * 
 * function Component() {
 *   // Access state and actions
 *   const { user, isAuthenticated, login, logout } = useAuthStore()
 *   
 *   if (!isAuthenticated) {
 *     return <LoginDialog onLogin={login} />
 *   }
 *   
 *   return (
 *     <div>
 *       <p>Welcome, {user?.username}</p>
 *       <button onClick={logout}>Logout</button>
 *     </div>
 *   )
 * }
 * ```
 * 
 * Selectors for Performance:
 * 
 * ```tsx
 * // Only re-render when user changes
 * const user = useAuthStore(state => state.user)
 * 
 * // Only re-render when isAuthenticated changes
 * const isAuthenticated = useAuthStore(state => state.isAuthenticated)
 * 
 * // Actions don't cause re-renders (they're stable)
 * const login = useAuthStore(state => state.login)
 * ```
 */