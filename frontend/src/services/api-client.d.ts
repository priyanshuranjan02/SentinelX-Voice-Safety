export type HealthReport = {
  status: string
  service?: string
  dependencies?: Record<string, string>
  httpStatus: number
}

export type OperatorSession =
  | { authenticated: true; operator_id: string; subject: string; issuer: string; csrf_token: string; expires_at: string }
  | { authenticated: false; configured: boolean }

export function isDemoModeEnabled(value: string | undefined): boolean
export function fetchHealth(baseUrl: string, path: '/health/live' | '/health/ready', fetchImpl?: typeof fetch, timeoutMs?: number): Promise<HealthReport>
export function fetchSystemHealth(baseUrl: string, fetchImpl?: typeof fetch, now?: () => Date): Promise<{
  api: HealthReport | null
  readiness: HealthReport | null
  errors: (string | null)[]
  checkedAt: string
}>
export function fetchOperatorSession(baseUrl: string, fetchImpl?: typeof fetch): Promise<OperatorSession>
export function logoutOperator(baseUrl: string, csrfToken: string, fetchImpl?: typeof fetch): Promise<void>
