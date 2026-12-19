import { fetchOperatorSession as requestOperatorSession, fetchSystemHealth as requestSystemHealth, logoutOperator as requestLogoutOperator } from './api-client.js'

export const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '')
export const demoMode = import.meta.env.VITE_DEMO_MODE !== 'false'
export async function fetchSystemHealth() {
  return requestSystemHealth(apiBaseUrl)
}

export type OperatorSession = { authenticated: true; subject: string; issuer: string; csrf_token: string; expires_at: string } | { authenticated: false; configured: boolean }

export async function fetchOperatorSession(): Promise<OperatorSession> {
  return requestOperatorSession(apiBaseUrl)
}

export function beginLogin() {
  window.location.assign(`${apiBaseUrl}/api/v1/operator/auth/login`)
}

export async function logoutOperator(csrfToken: string) {
  return requestLogoutOperator(apiBaseUrl, csrfToken)
}
