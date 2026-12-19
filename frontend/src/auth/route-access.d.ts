import type { OperatorSession } from '../services/api-client.js'

export type OperatorRouteAccess = 'loading' | 'authorized' | 'sign_in' | 'not_configured'
export function operatorRouteAccess(session: OperatorSession | null, loading: boolean): OperatorRouteAccess
