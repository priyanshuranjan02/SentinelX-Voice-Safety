import { useEffect, useMemo, useState } from 'react'
import { ArrowRight, CircleAlert, Clock3, ShieldCheck, Sparkles, Activity, CheckCircle2, Database, KeyRound, Radio, ShieldQuestion } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Link } from 'react-router-dom'
import { demoAggregates, demoFindings, demoIncidents, getConversationActivity, outcomeDistribution } from '../data/demo'
import { relativeTime, titleCase } from '../lib/utils'
import { Badge, Card, CardHeading, DemoNote, DetailField, Drawer, PageHeader, Select } from '../components/ui'
import type { Finding } from '../types'
import { apiBaseUrl, demoMode, fetchSystemHealth } from '../services/api'
import type { HealthStatus } from '../types'

const ranges = [
  { value: 'today', label: 'Today' }, { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
]

export default function Overview() {
  const [range, setRange] = useState('7d')
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)
  const [health, setHealth] = useState<Awaited<ReturnType<typeof fetchSystemHealth>> | null>(null)
  const [healthLoading, setHealthLoading] = useState(!demoMode)
  const today = new Date().toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' })
  const chartData = useMemo(() => getConversationActivity(range as 'today' | '7d' | '30d'), [range])
  const chartTotals = chartData.reduce((totals, bucket) => ({ conversations: totals.conversations + bucket.conversations, evaluated: totals.evaluated + bucket.evaluated }), { conversations: 0, evaluated: 0 })
  const sampleCoverage = chartTotals.conversations ? Math.round(chartTotals.evaluated * 100 / chartTotals.conversations) : 0
  useEffect(() => {
    if (demoMode) return
    let active = true
    setHealthLoading(true)
    void fetchSystemHealth().then((result) => { if (active) setHealth(result) }).finally(() => { if (active) setHealthLoading(false) })
    return () => { active = false }
  }, [])
  if (!demoMode) return <>
    <PageHeader eyebrow={`${today.toUpperCase()} · OPERATIONS SNAPSHOT`} title="Overview" description="Live conversation and evaluation analytics are not available from the current backend read API." />
    <Card className="overview-capabilities">
      <div className="overview-capabilities-head"><div className="overview-capability-mark"><Activity size={19} /></div><div><p className="eyebrow">API MODE · LIVE CAPABILITIES</p><h2>Backend connection overview</h2><p>This workspace is connected only to health checks. No operational records or analytics are loaded.</p></div><span className="mode-chip">API MODE</span></div>
      <div className="overview-capability-grid">
        <section className="overview-capability-group"><h3><CheckCircle2 size={15} />Health endpoints</h3><EndpointStatus path="GET /health/live" label="API liveness" status={probeStatus(health?.api, health?.errors[0], healthLoading, 'alive')} error={health?.errors[0]} /><EndpointStatus path="GET /health/ready" label="Combined dependency readiness" status={probeStatus(health?.readiness, health?.errors[1], healthLoading, 'ready')} error={health?.errors[1]} /><p className="capability-footnote">Readiness reports PostgreSQL and Redis together. Individual health endpoints are not exposed.</p></section>
        <section className="overview-capability-group"><h3><ShieldQuestion size={15} />Operational APIs</h3><EndpointStatus path="Conversations, findings, risk and audit" label="Read endpoints" status="not_exposed" /><EndpointStatus path="Incident records" label="Protected reads" status="not_configured" /><p className="capability-footnote">Incident routes require verified operator authentication and tenant authorization.</p></section>
      </div>
      <div className="overview-access-context"><div><KeyRound size={15} /><span><small>Operator authentication</small><strong>Not configured</strong></span></div><div><Database size={15} /><span><small>Tenant context</small><strong>Not available</strong></span></div><div className="overview-capability-links"><Link className="button button-secondary" to="/system-health">System health <ArrowRight size={14} /></Link><a className="button button-quiet" href={`${apiBaseUrl}/docs`} target="_blank" rel="noreferrer">API documentation <Radio size={14} /></a></div></div>
    </Card>
  </>
  return <>
    <PageHeader eyebrow={`${today.toUpperCase()} · OPERATIONS SNAPSHOT`} title="Good afternoon, operator" description="A clear view of policy signals and processing activity across your workspace." action={<Select label="Time range" value={range} onChange={setRange} options={ranges} />} />
    <DemoNote />
    <section className="metric-grid" aria-label="Summary metrics">
      <Metric title="Sample conversations" value={String(demoAggregates.conversationCount)} note="Illustrative conversation records" icon={<Activity size={17} />} />
      <Metric title="Confirmed violations" value={String(demoAggregates.confirmedViolations)} note={`Of ${demoAggregates.evaluationCount} sample evaluations`} icon={<CircleAlert size={17} />} critical />
      <Metric title="Unresolved evidence" value={String(demoAggregates.unresolvedEvidence)} note="Inconclusive sample evaluations" icon={<Clock3 size={17} />} warning />
      <Metric title="Active incidents" value={String(demoAggregates.activeIncidents)} note={`Of ${demoAggregates.incidentSampleCount} sample records`} icon={<ShieldCheck size={17} />} critical />
    </section>
    <section className="overview-grid">
      <Card className="activity-card">
        <CardHeading title="Conversation activity" detail="Sample conversations and their evaluation records by time range" action={<span className="table-updated">Illustrative dataset</span>} />
        <div className="chart-legend"><span><i className="legend-cyan" /> Conversations</span><span><i className="legend-line" /> Evaluated</span></div>
        <div className="activity-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
          <defs><linearGradient id="conversationFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#37c5bf" stopOpacity={0.24} /><stop offset="100%" stopColor="#37c5bf" stopOpacity={0} /></linearGradient></defs>
          <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
          <XAxis dataKey="label" axisLine={false} tickLine={false} tick={{ fill: 'var(--text-tertiary)', fontSize: 11 }} dy={10} />
          <YAxis axisLine={false} tickLine={false} tick={{ fill: 'var(--text-tertiary)', fontSize: 11 }} />
          <Tooltip contentStyle={{ background: 'var(--surface-raised)', border: '1px solid var(--border)', borderRadius: 10, color: 'var(--text-primary)', boxShadow: 'var(--shadow-md)' }} />
          <Area type="monotone" dataKey="conversations" name="Conversations" stroke="#35bfb9" strokeWidth={2.2} fill="url(#conversationFill)" activeDot={{ r: 4, fill: '#35bfb9', stroke: 'var(--surface)' }} />
          <Area type="monotone" dataKey="evaluated" name="Evaluated" stroke="#74869b" strokeWidth={1.8} strokeDasharray="4 4" fill="transparent" activeDot={{ r: 3 }} />
        </AreaChart></ResponsiveContainer></div>
        <div className="chart-summary"><span><b>{chartTotals.conversations}</b> <small>sample conversations</small></span><span><b>{chartTotals.evaluated}</b> <small>with evaluation outcome</small></span><span className="summary-rate">{sampleCoverage}% sample coverage</span></div>
      </Card>
      <Card className="outcome-card">
        <CardHeading title="Policy outcomes" detail={`Share of ${demoAggregates.evaluationCount} sample evaluation records`} action={<span className="table-updated">Illustrative breakdown</span>} />
        <div className="outcome-chart"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={outcomeDistribution} dataKey="value" nameKey="name" innerRadius={64} outerRadius={86} paddingAngle={3} stroke="none">{outcomeDistribution.map((entry) => <Cell key={entry.name} fill={entry.color} />)}</Pie><Tooltip contentStyle={{ background: 'var(--surface-raised)', border: '1px solid var(--border)', borderRadius: 10, color: 'var(--text-primary)' }} formatter={(value, name) => [`${value}% of sample evaluations`, name]} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{demoAggregates.evaluationCount}</strong><span>sample runs</span></div></div>
        <div className="outcome-legend">{outcomeDistribution.map((entry) => <div key={entry.name}><span><i style={{ background: entry.color }} />{entry.name}</span><strong>{entry.value}%</strong></div>)}</div>
      </Card>
    </section>
    <section className="overview-grid lower-grid">
      <Card className="findings-card"><CardHeading title="Recent findings" detail="Latest policy evaluation results" action={<Link className="text-link" to="/policy-violations">View all <ArrowRight size={14} /></Link>} />
        <div className="table-wrap"><table><thead><tr><th>Finding</th><th>Policy</th><th>Outcome</th><th>Time</th></tr></thead><tbody>{demoFindings.slice(0, 4).map((finding) => <tr key={finding.id} tabIndex={0} aria-label={`Open finding ${finding.id}`} className="click-row" onClick={() => setSelectedFinding(finding)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelectedFinding(finding) } }}><td><strong className="row-primary">{finding.id}</strong><small>{finding.conversationId}</small></td><td className="policy-cell">{finding.policy}</td><td><Badge value={finding.outcome} /></td><td className="muted-cell">{relativeTime(finding.occurredAt)}</td></tr>)}</tbody></table></div>
      </Card>
      <div className="overview-side-stack">
        <Card className="incident-card"><CardHeading title="Incident activity" detail={`${demoAggregates.activeIncidents} active illustrative records`} action={<Link className="text-link" to="/incidents">All incidents <ArrowRight size={14} /></Link>} />
          <div className="incident-list">{demoIncidents.slice(0, 3).map((incident) => <div key={incident.id} className="incident-item"><div className={`incident-icon sev-${incident.severity}`}><CircleAlert size={15} /></div><div className="incident-copy"><strong>{incident.title}</strong><span>{incident.id} · {relativeTime(incident.updatedAt)}</span></div><span className="incident-severity">{titleCase(incident.severity)}</span></div>)}</div>
        </Card>
        <Card className="health-summary"><CardHeading title="System health" detail="Illustrative service state · not checked" action={<Link className="text-link" to="/system-health">Details <ArrowRight size={14} /></Link>} />
          <div className="health-row"><span><i className="health-dot healthy" />API service</span><b>{demoMode ? 'Operational' : 'Check status'}</b></div>
          <div className="health-row"><span><i className="health-dot healthy" />PostgreSQL</span><b>{demoMode ? 'Operational' : 'Check status'}</b></div>
          <div className="health-row"><span><i className="health-dot down" />Redis Streams</span><b>{demoMode ? 'Unavailable · demo sample' : 'Check status'}</b></div>
        </Card>
      </div>
    </section>
    <div className="overview-footnote"><Sparkles size={14} />Counts above are derived from the six illustrative conversations and their six sample evaluation records.<span className="overview-footnote-gap" /> <Link to="/conversations">Explore conversations <ArrowRight size={13} /></Link></div>
    {selectedFinding && <Drawer title={selectedFinding.id} subtitle={selectedFinding.policy} onClose={() => setSelectedFinding(null)}><div className="drawer-badges"><Badge value={selectedFinding.outcome} /><Badge value={selectedFinding.severity} /><Badge value={selectedFinding.evidenceIntegrity} /></div><p className="detail-copy">{selectedFinding.evidence}</p><div className="detail-grid overview-detail-grid"><DetailField label="Reason code"><code>{selectedFinding.reason}</code></DetailField><DetailField label="Conversation">{selectedFinding.conversationId}</DetailField><DetailField label="Agent">{selectedFinding.agent}</DetailField><DetailField label="Evidence">Illustrative reference · not persisted history</DetailField></div><div className="evidence-caveat"><CircleAlert size={15} /><span>Sample data only. Transcript text is not represented as proof of a structured policy fact.</span></div></Drawer>}
  </>
}

function probeStatus(report: { status: string } | null | undefined, error: string | null | undefined, loading: boolean, healthyStatus: string): HealthStatus {
  if (loading) return 'loading'
  if (report?.status === healthyStatus) return 'healthy'
  if (report?.status === 'not_ready' || report) return 'degraded'
  return error ? 'unavailable' : 'not_configured'
}

function EndpointStatus({ path, label, status, error }: { path: string; label: string; status: HealthStatus; error?: string | null }) {
  return <div className="overview-endpoint"><span><code>{path}</code><small>{label}{error && <em>{error}</em>}</small></span><StatusPill status={status} /></div>
}

function StatusPill({ status }: { status: HealthStatus }) {
  const labels: Record<HealthStatus, string> = { healthy: 'Healthy', degraded: 'Degraded', unavailable: 'Unavailable', not_exposed: 'Not exposed', not_configured: 'Not configured', loading: 'Loading', illustrative: 'Illustrative' }
  return <span className={`health-state is-${status.replace('_', '-')}`}><i />{labels[status]}</span>
}

function Metric({ title, value, note, icon, warning, critical }: { title: string; value: string; note: string; icon: React.ReactNode; warning?: boolean; critical?: boolean }) {
  return <Card className="metric-card"><div className={`metric-icon ${critical ? 'metric-critical' : warning ? 'metric-warning' : ''}`}>{icon}</div><div className="metric-meta"><span>{title}</span><strong>{value}</strong><small>{note}</small></div></Card>
}
