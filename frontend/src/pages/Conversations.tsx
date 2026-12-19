import { useMemo, useState } from 'react'
import { ArrowRight, AudioLines, ChevronRight, Clock3, ShieldAlert } from 'lucide-react'
import { demoAggregates, demoConversations, demoFindings } from '../data/demo'
import type { Conversation } from '../types'
import { relativeTime, titleCase } from '../lib/utils'
import { Badge, Card, CardHeading, CapabilityEmptyState, DemoNote, DetailField, Drawer, EmptyState, PageHeader, SearchBox, Select } from '../components/ui'
import { demoMode } from '../services/api'

export default function Conversations() {
  const [query, setQuery] = useState('')
  const [outcome, setOutcome] = useState('all')
  const [range, setRange] = useState('all')
  const [selected, setSelected] = useState<Conversation | null>(null)
  const rows = useMemo(() => demoConversations.filter((c) => {
    const match = `${c.id} ${c.tenant} ${c.agent}`.toLowerCase().includes(query.toLowerCase())
    const rangeMatch = range === 'all' || Date.now() - new Date(c.startedAt).getTime() < (range === '24h' ? 24 : 168) * 60 * 60_000
    return match && rangeMatch && (outcome === 'all' || c.outcome === outcome)
  }), [query, outcome, range])
  if (!demoMode) return <Unavailable title="Conversation records are not connected" detail="The backend currently accepts conversation events but does not expose a conversation search or detail read API. No local illustrative records are shown in API mode." />
  return <>
    <PageHeader eyebrow="MONITORING / SESSION INDEX" title="Conversations" description="Explore conversation processing state and the evidence attached to each evaluation." action={<button className="button button-secondary" disabled title="Export is unavailable in this demo dataset"><span>Export</span><ArrowRight size={15} /></button>} />
    <DemoNote />
    <div className="mini-stats"><span><b>{demoAggregates.conversationCount}</b> sample conversations</span><span><b>{demoAggregates.evaluatedConversationCount}/{demoAggregates.conversationCount}</b> with outcomes</span><span><b>{demoAggregates.unresolvedEvidence}</b> inconclusive evaluations</span><span><b>{demoAggregates.incompleteConversations}</b> incomplete sequence sample</span></div>
    <Card className="records-card"><CardHeading title="Conversation index" detail={`${rows.length} records in the illustrative dataset`} action={<span className="table-updated"><Clock3 size={13} /> Sample data</span>} />
      <div className="table-toolbar"><SearchBox value={query} onChange={setQuery} placeholder="Search conversation, tenant, agent…" global /><Select label="Filter by outcome" value={outcome} onChange={setOutcome} options={[{ value: 'all', label: 'All outcomes' }, { value: 'VIOLATION', label: 'Violation' }, { value: 'INCONCLUSIVE', label: 'Inconclusive' }, { value: 'PASS', label: 'Pass' }, { value: 'NOT_APPLICABLE', label: 'Not applicable' }]} /><Select label="Filter by date range" value={range} onChange={setRange} options={[{ value: 'all', label: 'Any time' }, { value: '24h', label: 'Last 24 hours' }, { value: '7d', label: 'Last 7 days' }]} /></div>
      <div className="table-wrap"><table><thead><tr><th>Conversation</th><th>Tenant / agent</th><th>Started</th><th>Duration</th><th>Segments</th><th>Outcome</th><th>Status</th><th /></tr></thead><tbody>{rows.map((row) => <tr key={row.id} tabIndex={0} aria-label={`Open conversation ${row.id}`} className="click-row" onClick={() => setSelected(row)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(row) } }}><td><strong className="row-primary">{row.id}</strong><small>{row.lastEvent}</small></td><td><span>{row.tenant}</span><small>{row.agent}</small></td><td className="muted-cell">{relativeTime(row.startedAt)}</td><td>{row.duration}</td><td>{row.segments}</td><td><Badge value={row.outcome} /></td><td><Badge value={row.status} /></td><td><ChevronRight size={16} className="row-chevron" /></td></tr>)}</tbody></table>{rows.length === 0 && <EmptyState title="No matching conversations" detail="Try another search term or outcome filter." />}</div>
      <div className="table-footer">Showing {rows.length} of {demoConversations.length} illustrative records <span>Page 1 of 1 <button aria-label="Previous page" disabled>‹</button><button aria-label="Next page" disabled>›</button></span></div>
    </Card>
    {selected && <Drawer title={selected.id} subtitle={`${selected.tenant} · ${selected.agent}`} onClose={() => setSelected(null)}>
      <div className="drawer-badges"><Badge value={selected.outcome} /><Badge value={selected.status} /></div>
      <div className="detail-grid"><DetailField label="Started">{new Date(selected.startedAt).toLocaleString()}</DetailField><DetailField label="Duration">{selected.duration}</DetailField><DetailField label="Transcript segments">{selected.segments}</DetailField><DetailField label="Evaluation records">{selected.evaluationCount}</DetailField></div>
      <div className="drawer-section"><h3>Evidence timeline</h3><p className="section-hint">Transcript content and structured producer claims are shown as different evidence classes.</p>
        {(() => {
          const evaluation = demoFindings.find((finding) => finding.conversationId === selected.id)
          const evidenceTitle = selected.outcome === 'VIOLATION' ? 'Required verification absent' : selected.outcome === 'INCONCLUSIVE' ? 'Evidence unresolved' : selected.outcome === 'PASS' ? 'Structured evidence present' : 'No registered trigger'
          return <div className="timeline"><div className="timeline-entry transcript"><i /><span>Transcript</span><div><b>Transcript segment</b><p>Sample transcript excerpt for {selected.id}.</p><small>Original transcript · not a verified policy fact</small></div></div>
            <div className="timeline-entry fact"><i /><span>Evidence</span><div><b>{evidenceTitle}</b><p>{evaluation?.evidence ?? 'No evaluation record is associated with this sample.'}</p><small>Illustrative structured-evidence summary</small></div></div>
            <div className="timeline-entry finding"><i /><span>Result</span><div><b>Derived evaluation</b><p>{evaluation?.reason ?? 'No evaluation record'}</p><small>Outcome: {titleCase(selected.outcome)}</small></div></div></div>
        })()}
      </div>
      <div className="evidence-caveat"><ShieldAlert size={16} /><span>Transcript wording is not treated as proof of consent, identity, action, or handoff. Evaluation uses explicit structured claims and their evidence references.</span></div>
    </Drawer>}
  </>
}

function Unavailable({ title, detail }: { title: string; detail: string }) {
  return <><PageHeader eyebrow="MONITORING" title="Conversations" description="Conversation records and evidence timelines." /><CapabilityEmptyState kind="conversations" icon={<AudioLines size={23} />} title={title} detail={detail}><span className="capability-tag"><AudioLines size={14} />Conversation list and detail reads are not exposed</span></CapabilityEmptyState></>
}
