export type Outcome = 'VIOLATION' | 'INCONCLUSIVE' | 'PASS' | 'NOT_APPLICABLE'
export type ConversationStatus = 'active' | 'incomplete' | 'completed'
export type IncidentStatus = 'open' | 'acknowledged' | 'investigating' | 'resolved'

export interface Finding {
  id: string
  conversationId: string
  agent: string
  policy: string
  outcome: Outcome
  severity: 'critical' | 'high' | 'medium' | 'low'
  reason: string
  occurredAt: string
  evidence: string
  evidenceIntegrity: 'verified' | 'quarantined' | 'not_present'
}

export interface Conversation {
  id: string
  tenant: string
  agent: string
  startedAt: string
  duration: string
  status: ConversationStatus
  outcome: Outcome
  segments: number
  evaluationCount: number
  lastEvent: string
}

export interface Incident {
  id: string
  title: string
  conversationId: string
  status: IncidentStatus
  severity: 'critical' | 'high' | 'medium' | 'low'
  owner: string
  updatedAt: string
  summary: string
}

export interface HealthReport {
  status: string
  service?: string
  dependencies?: Record<string, string>
  httpStatus?: number
}

export type HealthStatus = 'healthy' | 'degraded' | 'unavailable' | 'not_exposed' | 'not_configured' | 'loading' | 'illustrative'
