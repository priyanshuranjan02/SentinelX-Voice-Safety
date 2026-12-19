import { useMemo, useState } from 'react'
import { ArrowRight, CircleAlert, ShieldCheck, ShieldQuestion } from 'lucide-react'
import { Link } from 'react-router-dom'
import { demoAggregates, demoFindings } from '../data/demo'
import type { Finding, Outcome } from '../types'
import { relativeTime, titleCase } from '../lib/utils'
import { Badge, CapabilityEmptyState, Card, CardHeading, DemoNote, DetailField, Drawer, EmptyState, PageHeader, SearchBox, Select } from '../components/ui'
import { demoMode } from '../services/api'

export default function PolicyViolations() {
  const [query, setQuery] = useState('')
  const [outcome, setOutcome] = useState('all')
  const [range, setRange] = useState('all')
  const [selected, setSelected] = useState<Finding | null>(null)
  const rows = useMemo(() => demoFindings.filter((f) => `${f.id} ${f.conversationId} ${f.policy} ${f.reason}`.toLowerCase().includes(query.toLowerCase()) && (outcome === 'all' || f.outcome === outcome) && (range === 'all' || Date.now() - new Date(f.occurredAt).getTime() < (range === '24h' ? 24 : 168) * 60 * 60_000)), [query, outcome, range])
  if (!demoMode) return <><PageHeader eyebrow="EVALUATION / FINDINGS" title="Policy violations" description="Review deterministic policy outcomes and linked evidence." /><Unavailable /></>
  return <>
    <PageHeader eyebrow="EVALUATION / FINDINGS" title="Policy violations" description="Review policy outcomes with their reason codes and evidence integrity state." action={<button className="button button-secondary" disabled title="Export is unavailable for demo data">Export findings <ArrowRight size={15} /></button>} />
    <DemoNote />
    <section className="metric-grid three-metrics"><SmallMetric label="Confirmed violations" value={String(demoAggregates.confirmedViolations)} note={`Of ${demoAggregates.evaluationCount} sample evaluations`} icon={<CircleAlert size={17} />} color="red" /><SmallMetric label="Unresolved evidence" value={String(demoAggregates.unresolvedEvidence)} note="INCONCLUSIVE outcomes; not passes" icon={<ShieldQuestion size={17} />} color="amber" /><SmallMetric label="Verified evidence" value={`${demoAggregates.verifiedEvidenceCount}/${demoAggregates.evaluationCount}`} note="Sample evaluations marked verified" icon={<ShieldCheck size={17} />} color="green" /></section>
    <Card className="records-card"><CardHeading title="Sample evaluation records" detail={`${rows.length} of ${demoAggregates.evaluationCount} illustrative outcomes`} action={<span className="table-updated">All outcomes, including PASS and NOT APPLICABLE</span>} />
      <div className="table-toolbar"><SearchBox value={query} onChange={setQuery} placeholder="Search findings, policies, reason codes…" /><Select label="Filter by outcome" value={outcome} onChange={setOutcome} options={[{ value: 'all', label: 'All outcomes' }, ...(['VIOLATION', 'INCONCLUSIVE', 'PASS', 'NOT_APPLICABLE'] as Outcome[]).map((x) => ({ value: x, label: titleCase(x) }))]} /><Select label="Filter by date range" value={range} onChange={setRange} options={[{ value: 'all', label: 'Any time' }, { value: '24h', label: 'Last 24 hours' }, { value: '7d', label: 'Last 7 days' }]} /></div>
      <div className="table-wrap"><table><thead><tr><th>Finding</th><th>Policy / reason</th><th>Conversation</th><th>Outcome</th><th>Severity</th><th>Evidence</th><th>Time</th><th /></tr></thead><tbody>{rows.map((f) => <tr key={f.id} tabIndex={0} aria-label={`Open finding ${f.id}`} className="click-row" onClick={() => setSelected(f)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(f) } }}><td><strong className="row-primary">{f.id}</strong><small>{f.agent}</small></td><td><span className="policy-cell">{f.policy}</span><small className="reason-code">{f.reason}</small></td><td className="mono-cell">{f.conversationId}</td><td><Badge value={f.outcome} /></td><td><Badge value={f.severity} /></td><td><Badge value={f.evidenceIntegrity} /></td><td className="muted-cell">{relativeTime(f.occurredAt)}</td><td><ArrowRight className="row-chevron" size={15} /></td></tr>)}</tbody></table>{rows.length === 0 && <EmptyState title="No matching findings" detail="Adjust the search or outcome filter." />}</div>
      <div className="table-footer">Illustrative findings only <span>1–{rows.length} of {rows.length}</span></div>
    </Card>
    {selected && <Drawer title={selected.id} subtitle={selected.policy} onClose={() => setSelected(null)}><div className="drawer-badges"><Badge value={selected.outcome} /><Badge value={selected.severity} /><Badge value={selected.evidenceIntegrity} /></div><div className="drawer-section"><h3>Evaluation summary</h3><p className="detail-copy">{selected.evidence}</p></div><div className="detail-grid"><DetailField label="Reason code"><code>{selected.reason}</code></DetailField><DetailField label="Conversation"><Link to={`/conversations`} className="text-link">{selected.conversationId}</Link></DetailField><DetailField label="Source type">Illustrative evaluation run</DetailField><DetailField label="Evidence integrity">{titleCase(selected.evidenceIntegrity)}</DetailField></div><div className="drawer-section"><h3>Evidence references</h3><div className="evidence-reference"><div className="evidence-ref-mark">E</div><div><b>Event reference · sequence 18</b><small>event_id: evt-demo-91f0 · content hash: illustrative</small></div></div><p className="section-hint">Transcript content is not duplicated here. A cited transcript is not itself proof that a structured policy fact is true.</p></div></Drawer>}
  </>
}

function SmallMetric({ label, value, note, icon, color }: { label: string; value: string; note: string; icon: React.ReactNode; color: string }) {
  return <Card className="small-metric"><div className={`small-metric-icon ${color}`}>{icon}</div><div><span>{label}</span><strong>{value}</strong><small>{note}</small></div></Card>
}
function Unavailable() { return <CapabilityEmptyState kind="policy" icon={<ShieldQuestion size={23} />} title="Finding records are not connected" detail="The backend does not expose policy finding or evaluation read endpoints. Sample findings are hidden in API mode."><span className="capability-tag"><ShieldCheck size={14} />Policy outcomes require a findings read API</span></CapabilityEmptyState> }
