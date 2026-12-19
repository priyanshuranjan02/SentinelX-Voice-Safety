import test from 'node:test'
import assert from 'node:assert/strict'

import {
  fetchHealth,
  fetchOperatorSession,
  fetchSystemHealth,
  logoutOperator,
} from '../src/services/api-client.js'
import { operatorRouteAccess } from '../src/auth/route-access.js'

function response(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    json: async () => body,
  }
}

test('health success preserves the backend status and exposed dependencies', async () => {
  const report = await fetchHealth('https://sentinelx.test', '/health/ready', async () => response(200, {
    status: 'ready', dependencies: { postgres: 'connected', redis: 'connected', worker: null },
  }))
  assert.equal(report.status, 'ready')
  assert.equal(report.dependencies.postgres, 'connected')
  assert.equal('worker' in report.dependencies, false)
})

test('readiness HTTP 503 remains not_ready, never healthy', async () => {
  const report = await fetchHealth('https://sentinelx.test', '/health/ready', async () => response(503, {
    detail: { status: 'not_ready', dependencies: { postgres: 'connected', redis: 'unavailable' } },
  }))
  assert.equal(report.status, 'not_ready')
  assert.equal(report.httpStatus, 503)
})

test('health HTTP failure and network failure produce API errors without demo fallback', async () => {
  const failedHttp = await fetchSystemHealth('https://sentinelx.test', async (url) => {
    if (url.endsWith('/health/live')) return response(502, { detail: 'upstream failure' })
    return response(200, { status: 'ready' })
  }, () => new Date('2026-12-14T00:00:00Z'))
  assert.equal(failedHttp.api, null)
  assert.match(failedHttp.errors[0], /upstream failure/)
  assert.equal(failedHttp.readiness.status, 'ready')
  assert.equal(failedHttp.checkedAt, '2026-12-14T00:00:00.000Z')

  const failedNetwork = await fetchSystemHealth('https://sentinelx.test', async () => {
    throw new TypeError('network unavailable')
  })
  assert.deepEqual([failedNetwork.api, failedNetwork.readiness], [null, null])
  assert.equal(failedNetwork.errors.length, 2)
  assert.ok(failedNetwork.errors.every(Boolean))
})

test('health request timeout aborts and reports an explicit timeout', async () => {
  await assert.rejects(
    fetchHealth('https://sentinelx.test', '/health/live', (_url, options) => new Promise((_resolve, reject) => {
      options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
    }), 5),
    /timed out after 0.005 seconds/,
  )
})

test('operator session distinguishes expired, disabled, and authenticated states', async () => {
  assert.deepEqual(await fetchOperatorSession('https://sentinelx.test', async () => response(401, {})), {
    authenticated: false, configured: true,
  })
  assert.deepEqual(await fetchOperatorSession('https://sentinelx.test', async () => response(503, {})), {
    authenticated: false, configured: false,
  })
  const session = await fetchOperatorSession('https://sentinelx.test', async (_url, options) => {
    assert.equal(options.credentials, 'include')
    return response(200, { authenticated: true, subject: 'op-1', issuer: 'https://id.test', csrf_token: 'csrf', expires_at: '2026-12-14T01:00:00Z' })
  })
  assert.equal(session.authenticated, true)
})

test('logout sends the CSRF token and route access never admits an unauthenticated session', async () => {
  let requestOptions
  await logoutOperator('https://sentinelx.test', 'csrf-secret', async (_url, options) => {
    requestOptions = options
    return response(204, null)
  })
  assert.equal(requestOptions.method, 'POST')
  assert.equal(requestOptions.credentials, 'include')
  assert.equal(requestOptions.headers['X-CSRF-Token'], 'csrf-secret')

  assert.equal(operatorRouteAccess(null, true), 'loading')
  assert.equal(operatorRouteAccess({ authenticated: false, configured: true }, false), 'sign_in')
  assert.equal(operatorRouteAccess({ authenticated: false, configured: false }, false), 'not_configured')
  assert.equal(operatorRouteAccess({ authenticated: true, subject: 'op', issuer: 'iss', csrf_token: 't', expires_at: 'x' }, false), 'authorized')
})
