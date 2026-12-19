export function operatorRouteAccess(session, loading) {
  if (loading) return 'loading'
  if (session?.authenticated === true) return 'authorized'
  return session?.configured ? 'sign_in' : 'not_configured'
}
