const HEALTH_TIMEOUT_MS = 5000

export function isDemoModeEnabled(value) {
  return value === 'true'
}

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseHealthReport(value, httpStatus) {
  if (!isRecord(value) || typeof value.status !== 'string') return null
  const dependencies = isRecord(value.dependencies)
    ? Object.fromEntries(Object.entries(value.dependencies).filter((entry) => typeof entry[1] === 'string'))
    : undefined
  return {
    status: value.status,
    service: typeof value.service === 'string' ? value.service : undefined,
    dependencies,
    httpStatus,
  }
}

export async function fetchHealth(baseUrl, path, fetchImpl = fetch, timeoutMs = HEALTH_TIMEOUT_MS) {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const response = await fetchImpl(`${baseUrl}${path}`, {
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    })
    const payload = await response.json().catch(() => null)
    const detail = isRecord(payload) ? payload.detail : undefined
    if (response.status === 503) {
      const notReady = parseHealthReport(detail, response.status)
      if (notReady?.status === 'not_ready') return notReady
    }
    if (!response.ok) {
      const message = typeof detail === 'string' ? detail : `HTTP ${response.status}`
      throw new Error(`${path} failed: ${message}`)
    }
    const report = parseHealthReport(payload, response.status)
    if (!report) throw new Error(`${path} returned an invalid health response`)
    return report
  } catch (error) {
    if (controller.signal.aborted) throw new Error(`${path} timed out after ${timeoutMs / 1000} seconds`)
    throw error instanceof Error ? error : new Error(`${path} request failed`)
  } finally {
    clearTimeout(timeout)
  }
}

export async function fetchSystemHealth(baseUrl, fetchImpl = fetch, now = () => new Date()) {
  const results = await Promise.allSettled([
    fetchHealth(baseUrl, '/health/live', fetchImpl),
    fetchHealth(baseUrl, '/health/ready', fetchImpl),
  ])
  return {
    api: results[0].status === 'fulfilled' ? results[0].value : null,
    readiness: results[1].status === 'fulfilled' ? results[1].value : null,
    errors: results.map((result) => result.status === 'rejected' ? String(result.reason) : null),
    checkedAt: now().toISOString(),
  }
}

export async function fetchOperatorSession(baseUrl, fetchImpl = fetch) {
  const response = await fetchImpl(`${baseUrl}/api/v1/operator/auth/session`, {
    credentials: 'include', headers: { Accept: 'application/json' },
  })
  if (response.status === 401) return { authenticated: false, configured: true }
  if (response.status === 503) return { authenticated: false, configured: false }
  if (!response.ok) throw new Error(`Session check failed: HTTP ${response.status}`)
  const body = await response.json()
  if (!isRecord(body) || body.authenticated !== true || typeof body.csrf_token !== 'string') {
    throw new Error('Session endpoint returned an invalid response')
  }
  return body
}

export async function logoutOperator(baseUrl, csrfToken, fetchImpl = fetch) {
  const response = await fetchImpl(`${baseUrl}/api/v1/operator/auth/logout`, {
    method: 'POST', credentials: 'include', headers: { 'X-CSRF-Token': csrfToken },
  })
  if (!response.ok && response.status !== 401) throw new Error(`Logout failed: HTTP ${response.status}`)
}
