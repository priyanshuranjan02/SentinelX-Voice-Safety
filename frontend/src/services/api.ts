import { fetchOperatorSession as requestOperatorSession, fetchSystemHealth as requestSystemHealth, isDemoModeEnabled, logoutOperator as requestLogoutOperator } from './api-client.js'
import type { OperatorSession } from './api-client.js'
export type { OperatorSession } from './api-client.js'

export const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '')
export const demoMode = isDemoModeEnabled(import.meta.env.VITE_DEMO_MODE)
export async function fetchSystemHealth() {
  return requestSystemHealth(apiBaseUrl)
}

export async function fetchOperatorSession(): Promise<OperatorSession> {
  return requestOperatorSession(apiBaseUrl)
}

export function beginLogin() {
  window.location.assign(`${apiBaseUrl}/api/v1/operator/auth/login`)
}

export async function logoutOperator(csrfToken: string) {
  return requestLogoutOperator(apiBaseUrl, csrfToken)
}
