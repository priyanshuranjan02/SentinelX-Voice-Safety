import { useMemo, useState } from 'react'
import { ArrowRight, ClipboardList, Search, ShieldCheck } from 'lucide-react'
import { auditEvents } from '../data/demo'
import { relativeTime } from '../lib/utils'
import { Badge, CapabilityEmptyState, Card, CardHeading, DemoNote, DetailField, Drawer, EmptyState, PageHeader, SearchBox, Select } from '../components/ui'
import { demoMode } from '../services/api'

type AuditRecord = typeof auditEvents[number]
export default function AuditExplorer() {
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('all')
  const [selected, setSelected] = useState<AuditRecord | null>(null)
  const rows = useMemo(() => auditEvents.filter((event) => `${event.id} ${event.type} ${event.actor} ${event.target} ${event.detail}`.toLowerCase().includes(query.toLowerCase()) && (category === 'all' || event.type.startsWith(category))), [category, query])
  if (!demoMode) return <><PageHeader eyebrow="GOVERNANCE / HISTORY" title="Audit explorer" description="Inspect recorded system and operator activity." /><CapabilityEmptyState kind="audit" icon={<ClipboardList size={23} />} title="Audit history is not connected" detail="No general audit-event read API is exposed by the backend. The incident API exposes tenant-protected incident events only; this page will not present invented records as system history."><span className="capability-tag"><ClipboardList size={14} />General audit history read is not exposed</span></CapabilityEmptyState></>
  return <>
    <PageHeader eyebrow="GOVERNANCE / HISTORY" title="Audit explorer" description="Search illustrative system activity and inspect the metadata retained with each event." />
    <DemoNote>Illustrative audit examples — not actual system or operator history.</DemoNote>
    <div className="audit-summary"><div><ShieldCheck size={18} /><span><b>Illustrative event examples</b><small>These rows are not persisted backend audit history</small></span></div><span className="audit-summary-label">All events shown are samples</span></div>
    <Card className="records-card"><CardHeading title="Event stream" detail={`${rows.length} sample records`} action={<span className="table-updated">Read-only view</span>} /><div className="table-toolbar"><SearchBox value={query} onChange={setQuery} placeholder="Search event, actor, target…" /><Select label="Filter audit events by category" value={category} onChange={setCategory} options={[{ value: 'all', label: 'All categories' }, ...['evaluation', 'conversation', 'incident', 'fact', 'consumer'].map((x) => ({ value: x, label: x[0].toUpperCase() + x.slice(1) }))]} /></div>
      <div className="table-wrap"><table><thead><tr><th>Event ID</th><th>Event type</th><th>Actor</th><th>Target</th><th>Timestamp</th><th /></tr></thead><tbody>{rows.map((row) => <tr key={row.id} tabIndex={0} aria-label={`Open illustrative audit event ${row.id}`} className="click-row" onClick={() => setSelected(row)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(row) } }}><td className="mono-cell">{row.id}</td><td><Badge value={row.type} /><small className="audit-illustrative-label">Illustrative event</small></td><td>{row.actor}</td><td className="mono-cell">{row.target}</td><td className="muted-cell">{relativeTime(row.time)}</td><td><ArrowRight size={15} className="row-chevron" /></td></tr>)}</tbody></table>{rows.length === 0 && <EmptyState title="No matching events" detail="Try another keyword or category." />}</div><div className="table-footer">Sample event identifiers are not persisted IDs <span>Page 1 of 1</span></div></Card>
    {selected && <Drawer title={selected.type} subtitle={selected.id} onClose={() => setSelected(null)}><div className="drawer-badges"><Badge value="illustrative" /></div><div className="detail-grid"><DetailField label="Actor">{selected.actor}</DetailField><DetailField label="Target">{selected.target}</DetailField><DetailField label="Timestamp">{new Date(selected.time).toLocaleString()}</DetailField><DetailField label="Event ID">{selected.id}</DetailField></div><div className="drawer-section"><h3>Event metadata</h3><p className="detail-copy">{selected.detail}</p></div><div className="evidence-caveat"><Search size={16} /><span>This record is sample content for the interface and is not an audit event retrieved from SentinelX.</span></div></Drawer>}
  </>
}
