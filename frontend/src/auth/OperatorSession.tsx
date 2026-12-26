import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import { beginLogin, demoMode, fetchOperatorSession, logoutOperator, type OperatorSession } from '../services/api'
import { operatorRouteAccess } from './route-access.js'

type SessionContextValue = {
  session: OperatorSession | null
  loading: boolean
  error: string | null
  refresh: () => Promise<void>
  logout: () => Promise<void>
}

const SessionContext = createContext<SessionContextValue | null>(null)

export function OperatorSessionProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<OperatorSession | null>(demoMode ? { authenticated: false, configured: false } : null)
  const [loading, setLoading] = useState(!demoMode)
  const [error, setError] = useState<string | null>(null)
  async function refresh() {
    if (demoMode) return
    setLoading(true); setError(null)
    try { setSession(await fetchOperatorSession()) }
    catch (cause) { setSession({ authenticated: false, configured: false }); setError(cause instanceof Error ? cause.message : 'Session check failed') }
    finally { setLoading(false) }
  }
  useEffect(() => { void refresh() }, [])
  async function logout() {
    setError(null)
    try {
      if (session?.authenticated) await logoutOperator(session.csrf_token)
      setSession({ authenticated: false, configured: true })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Sign out failed')
      throw cause
    }
  }
  const value = useMemo(() => ({ session, loading, error, refresh, logout }), [session, loading, error])
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}

export function useOperatorSession() {
  const value = useContext(SessionContext)
  if (!value) throw new Error('OperatorSessionProvider is missing')
  return value
}

export function OperatorRoute({ children }: { children: React.ReactNode }) {
  const { session, loading, error } = useOperatorSession()
  if (demoMode) return <>{children}</>
  const access = operatorRouteAccess(session, loading)
  if (access === 'loading') return <div className="route-loading" role="status">Checking operator session…</div>
  if (access === 'authorized') return <>{children}</>
  return <section className="capability-empty-state" role="status">
    <div className="empty-state-icon"><span>⌑</span></div>
    <p className="eyebrow">OPERATOR ACCESS</p>
    <h2>{access === 'sign_in' ? 'Sign in to continue' : 'Operator login is not configured'}</h2>
    <p>{error ?? (access === 'sign_in' ? 'Use your provisioned operator account to access tenant-protected pages.' : 'No authenticated identity or session is active. Operational routes stay protected.')}</p>
    {access === 'sign_in' && <button className="button button-primary" onClick={beginLogin}>Sign in with WorkOS</button>}
  </section>
}
