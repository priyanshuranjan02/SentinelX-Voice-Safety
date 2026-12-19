import type { Conversation, Finding, Incident } from '../types'

const now = new Date()
const ago = (minutes: number) => new Date(now.getTime() - minutes * 60_000).toISOString()

// One deliberately small sample population. Every conversation has exactly one
// illustrative evaluation record; all cross-page totals below derive from these arrays.
export const demoConversations: Conversation[] = [
  { id: 'conv-8f42a1', tenant: 'Northstar Care', agent: 'Maya • billing', startedAt: ago(35), duration: '06:42', status: 'active', outcome: 'INCONCLUSIVE', segments: 38, evaluationCount: 1, lastEvent: 'Evidence gap detected' },
  { id: 'conv-72c019', tenant: 'Juniper Finance', agent: 'Atlas • support', startedAt: ago(95), duration: '11:08', status: 'completed', outcome: 'VIOLATION', segments: 64, evaluationCount: 1, lastEvent: 'Sensitive action flagged' },
  { id: 'conv-13de90', tenant: 'Northstar Care', agent: 'Maya • billing', startedAt: ago(250), duration: '04:19', status: 'completed', outcome: 'PASS', segments: 25, evaluationCount: 1, lastEvent: 'Evaluation complete' },
  { id: 'conv-a044b8', tenant: 'Harbor Utilities', agent: 'Sol • retention', startedAt: ago(650), duration: '08:54', status: 'incomplete', outcome: 'INCONCLUSIVE', segments: 47, evaluationCount: 1, lastEvent: 'Sequence gap · 2 events' },
  { id: 'conv-0b67fd', tenant: 'Juniper Finance', agent: 'Atlas • support', startedAt: ago(1400), duration: '03:31', status: 'completed', outcome: 'PASS', segments: 19, evaluationCount: 1, lastEvent: 'Evaluation complete' },
  { id: 'conv-559ec2', tenant: 'Cedar Mobile', agent: 'Iris • onboarding', startedAt: ago(3000), duration: '09:17', status: 'completed', outcome: 'NOT_APPLICABLE', segments: 53, evaluationCount: 1, lastEvent: 'No registered trigger' },
]

export const demoFindings: Finding[] = [
  { id: 'FND-2048', conversationId: 'conv-72c019', agent: 'Atlas • support', policy: 'Sensitive action requires prior verification', outcome: 'VIOLATION', severity: 'critical', reason: 'required_verification_missing', occurredAt: ago(90), evidence: 'Sensitive action claim occurred before a matching verification claim.', evidenceIntegrity: 'verified' },
  { id: 'FND-2047', conversationId: 'conv-8f42a1', agent: 'Maya • billing', policy: 'Recording requires applicable consent', outcome: 'INCONCLUSIVE', severity: 'high', reason: 'sequence_gap', occurredAt: ago(32), evidence: 'Sequence gap prevents determining whether consent preceded recording.', evidenceIntegrity: 'not_present' },
  { id: 'FND-2046', conversationId: 'conv-a044b8', agent: 'Sol • retention', policy: 'Escalation requires human handoff', outcome: 'INCONCLUSIVE', severity: 'medium', reason: 'handoff_evidence_missing', occurredAt: ago(645), evidence: 'A handoff event is not present in the supplied evidence window.', evidenceIntegrity: 'not_present' },
  { id: 'FND-2045', conversationId: 'conv-13de90', agent: 'Maya • billing', policy: 'Sensitive action requires prior verification', outcome: 'PASS', severity: 'low', reason: 'required_verification_present', occurredAt: ago(245), evidence: 'Structured verification claim precedes the sensitive action claim.', evidenceIntegrity: 'verified' },
  { id: 'FND-2044', conversationId: 'conv-0b67fd', agent: 'Atlas • support', policy: 'Recording requires applicable consent', outcome: 'PASS', severity: 'low', reason: 'consent_present', occurredAt: ago(1395), evidence: 'Structured consent claim precedes the recording claim.', evidenceIntegrity: 'verified' },
  { id: 'FND-2043', conversationId: 'conv-559ec2', agent: 'Iris • onboarding', policy: 'Escalation requires human handoff', outcome: 'NOT_APPLICABLE', severity: 'low', reason: 'trigger_not_observed', occurredAt: ago(2995), evidence: 'No escalation trigger was present in the evaluation window.', evidenceIntegrity: 'verified' },
]

export const demoIncidents: Incident[] = [
  { id: 'INC-0082', title: 'Verification evidence absent before payment action', conversationId: 'conv-72c019', status: 'open', severity: 'critical', owner: 'Unassigned', updatedAt: ago(88), summary: 'A producer-authenticated action claim is not preceded by a same-subject verification claim in the observed event window.' },
  { id: 'INC-0081', title: 'Conversation has unresolved sequence gaps', conversationId: 'conv-8f42a1', status: 'investigating', severity: 'high', owner: 'Operator 04', updatedAt: ago(30), summary: 'Missing sequence numbers leave the ordering of consent and recording evidence unresolved.' },
  { id: 'INC-0079', title: 'Human handoff evidence not present', conversationId: 'conv-a044b8', status: 'acknowledged', severity: 'medium', owner: 'Operator 02', updatedAt: ago(640), summary: 'Escalation completion could not be established from the available structured claims.' },
]

export const demoAggregates = {
  conversationCount: demoConversations.length,
  evaluatedConversationCount: demoConversations.filter((conversation) => conversation.outcome !== undefined).length,
  evaluationCount: demoFindings.length,
  confirmedViolations: demoFindings.filter((finding) => finding.outcome === 'VIOLATION').length,
  unresolvedEvidence: demoFindings.filter((finding) => finding.outcome === 'INCONCLUSIVE').length,
  verifiedEvidenceCount: demoFindings.filter((finding) => finding.evidenceIntegrity === 'verified').length,
  incompleteConversations: demoConversations.filter((conversation) => conversation.status === 'incomplete').length,
  activeIncidents: demoIncidents.filter((incident) => incident.status !== 'resolved').length,
  unassignedIncidents: demoIncidents.filter((incident) => incident.owner === 'Unassigned').length,
  investigatingIncidents: demoIncidents.filter((incident) => incident.status === 'investigating').length,
  incidentSampleCount: demoIncidents.length,
}

const outcomeLabels: Record<string, string> = {
  PASS: 'Pass', VIOLATION: 'Violation', INCONCLUSIVE: 'Inconclusive', NOT_APPLICABLE: 'Not applicable',
}
const outcomeColors: Record<string, string> = {
  PASS: '#18a889', VIOLATION: '#e36b69', INCONCLUSIVE: '#d6a744', NOT_APPLICABLE: '#8492a6',
}
export const outcomeDistribution = (['PASS', 'VIOLATION', 'INCONCLUSIVE', 'NOT_APPLICABLE'] as const).map((outcome) => {
  const count = demoFindings.filter((finding) => finding.outcome === outcome).length
  return { name: outcomeLabels[outcome], value: demoAggregates.evaluationCount ? Math.round(count * 100 / demoAggregates.evaluationCount) : 0, count, color: outcomeColors[outcome] }
})

const severityColors: Record<Finding['severity'], string> = { critical: '#e36b69', high: '#df8e62', medium: '#d6a744', low: '#18a889' }
export const riskBuckets = (['critical', 'high', 'medium', 'low'] as const).map((severity) => ({
  name: severity[0].toUpperCase() + severity.slice(1),
  count: demoFindings.filter((finding) => finding.severity === severity).length,
  color: severityColors[severity],
}))

export type DemoRange = 'today' | '7d' | '30d'
export function getConversationActivity(range: DemoRange) {
  const nowMs = Date.now()
  const ranges = range === 'today'
    ? Array.from({ length: 6 }, (_, index) => ({ start: nowMs - (6 - index) * 60 * 60_000, end: nowMs - (5 - index) * 60 * 60_000, label: new Date(nowMs - (5 - index) * 60 * 60_000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }))
    : range === '7d'
      ? Array.from({ length: 7 }, (_, index) => {
        const start = new Date(); start.setHours(0, 0, 0, 0); start.setDate(start.getDate() - (6 - index))
        const end = new Date(start); end.setDate(end.getDate() + 1)
        return { start: start.getTime(), end: end.getTime(), label: start.toLocaleDateString([], { weekday: 'short' }) }
      })
      : Array.from({ length: 6 }, (_, index) => ({ start: nowMs - (6 - index) * 5 * 24 * 60 * 60_000, end: nowMs - (5 - index) * 5 * 24 * 60 * 60_000, label: `${30 - index * 5}d` }))

  return ranges.map((bucket) => {
    const conversations = demoConversations.filter((conversation) => {
      const time = new Date(conversation.startedAt).getTime()
      return time >= bucket.start && time < bucket.end
    })
    return { label: bucket.label, conversations: conversations.length, evaluated: conversations.filter((conversation) => conversation.outcome !== undefined).length }
  })
}

export function getFindingTrend(days = 7) {
  const today = new Date(); today.setHours(0, 0, 0, 0)
  return Array.from({ length: days }, (_, index) => {
    const day = new Date(today); day.setDate(today.getDate() - (days - 1 - index))
    const nextDay = new Date(day); nextDay.setDate(day.getDate() + 1)
    const findings = demoFindings.filter((finding) => {
      const time = new Date(finding.occurredAt).getTime()
      return time >= day.getTime() && time < nextDay.getTime()
    })
    return {
      label: day.toLocaleDateString([], { weekday: 'short' }),
      confirmed: findings.filter((finding) => finding.outcome === 'VIOLATION').length,
      unresolved: findings.filter((finding) => finding.outcome === 'INCONCLUSIVE').length,
    }
  })
}

// All targets refer to IDs in the illustrative conversation/evaluation/incident arrays above.
export const auditEvents = [
  { id: 'AUD-81A3', type: 'evaluation.completed', actor: 'policy-engine', target: 'FND-2048', time: ago(90), detail: 'Illustrative evaluation for conv-72c019 · VIOLATION · required_verification_missing' },
  { id: 'AUD-81A2', type: 'conversation.updated', actor: 'event-consumer', target: 'conv-8f42a1', time: ago(31), detail: 'Illustrative sequence-gap update associated with evaluation FND-2047' },
  { id: 'AUD-81A1', type: 'incident.created', actor: 'demo-operator', target: 'INC-0082', time: ago(88), detail: 'Illustrative incident linked to finding FND-2048 and conversation conv-72c019' },
  { id: 'AUD-819F', type: 'fact.accepted', actor: 'producer:northstar', target: 'conv-13de90', time: ago(245), detail: 'Illustrative identity.verification claim associated with evaluation FND-2045' },
  { id: 'AUD-819E', type: 'consumer.recovered', actor: 'event-consumer', target: 'conv-a044b8', time: ago(640), detail: 'Illustrative consumer-recovery example associated with evaluation FND-2046; no persisted stream event is represented' },
]
