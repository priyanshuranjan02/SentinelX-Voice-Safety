import { useCallback, useEffect, useState } from 'react'
import { Activity, Check, Clock3, Database, Radio, RefreshCw, Server, WifiOff } from 'lucide-react'
import { fetchSystemHealth, demoMode } from '../services/api'
import type { HealthReport, HealthStatus } from '../types'
import { Card, CardHeading, DemoNote, PageHeader } from '../components/ui'

type HealthState = Awaited<ReturnType<typeof fetchSystemHealth>>

export default function SystemHealth() {
  const [health, setHealth] = useState<HealthState | null>(null)
  const [loading, setLoading] = useState(!demoMode)
  const refresh = useCallback(async () => {
    if (demoMode) return
    setLoading(true)
    try { setHealth(await fetchSystemHealth()) } finally { setLoading(false) }
  }, [])
  useEffect(() => { void refresh() }, [refresh])

  const dependencies = health?.readiness?.dependencies
  const apiStatus = demoMode ? 'illustrative' : probeStatus(health?.api, health?.errors[0], loading, 'alive')
  const readinessStatus = demoMode ? 'illustrative' : probeStatus(health?.readiness, health?.errors[1], loading, 'ready')
  const postgresStatus = demoMode ? 'illustrative' : dependencyStatus(dependencies, 'postgres', loading)
  const redisStatus = demoMode ? 'illustrative' : dependencyStatus(dependencies, 'redis', loading)
  const errors = health?.errors.flatMap((error, index) => error ? [{ endpoint: index === 0 ? '/health/live' : '/health/ready', error }] : []) ?? []

  return <>
    <PageHeader eyebrow="OPERATIONS / SERVICE STATUS" title="System health" description="Check API liveness and dependency readiness from the backend's actual health responses." action={!demoMode && <button className="button button-secondary" onClick={() => void refresh()} disabled={loading}><RefreshCw size={15} className={loading ? 'spin' : ''} />Refresh checks</button>} />
    {demoMode ? <DemoNote>Illustrative status cards — no health endpoint is being polled in demo mode.</DemoNote> : <div className="live-check-note"><span className="live-dot" />Only GET /health/live and GET /health/ready are polled. Dependency status is reported together by readiness.</div>}
    <section className="health-grid" aria-label="Service health checks">
      <HealthCard name="FastAPI liveness" icon={<Server size={18} />} state={apiStatus} demoState="Operational" description={demoMode ? 'Illustrative sample; no request was made.' : 'Healthy only when /health/live returns status alive.'} foot={demoMode ? 'Demo sample' : '/health/live'} />
      <HealthCard name="Dependency readiness" icon={<Activity size={18} />} state={readinessStatus} demoState="Degraded" description={demoMode ? 'Illustrative combined dependency state; no request was made.' : 'PostgreSQL and Redis are checked together by /health/ready.'} foot={demoMode ? 'Demo sample' : '/health/ready'} />
      <HealthCard name="PostgreSQL" icon={<Database size={18} />} state={postgresStatus} demoState="Operational" description={demoMode ? 'Illustrative database state; no request was made.' : 'Individual state is read from the combined readiness response only.'} foot={demoMode ? 'Demo sample' : 'Combined readiness response'} />
      <HealthCard name="Redis" icon={<Radio size={18} />} state={redisStatus} demoState="Unavailable" description={demoMode ? 'Illustrative Redis state; no request was made.' : 'Individual state is read from the combined readiness response only.'} foot={demoMode ? 'Demo sample' : 'Combined readiness response'} />
      <HealthCard name="Outbox and workers" icon={<Activity size={18} />} state={demoMode ? 'illustrative' : 'not_exposed'} demoState="Not exposed" description={demoMode ? 'Illustrative capability state; no worker check was made.' : 'No backend health endpoint exposes worker or outbox status.'} foot={demoMode ? 'Demo sample' : 'No health endpoint'} />
    </section>
    {!demoMode && errors.length > 0 && <div className="health-errors" role="alert"><div className="health-errors-heading"><WifiOff size={16} /><strong>Health requests failed</strong></div>{errors.map(({ endpoint, error }) => <p key={endpoint}><code>{endpoint}</code> · {error}</p>)}</div>}
    {!demoMode && health?.readiness?.dependencies && <Card className="dependency-card"><CardHeading title="Readiness dependencies" detail="Both services are reported by the same GET /health/ready response" action={<span className="table-updated"><Clock3 size={13} />Checked {new Date(health.checkedAt).toLocaleTimeString()}</span>} /><div className="dependency-list">{Object.entries(health.readiness.dependencies).map(([name, state]) => <div key={name}><span>{name}</span><StateLabel state={mapDependency(state)} /></div>)}</div></Card>}
    {!demoMode && health?.checkedAt && errors.length === 0 && <p className="health-checked-at"><Clock3 size={13} />Last checked {new Date(health.checkedAt).toLocaleString()}</p>}
    <Card className="health-explanation"><div className="health-explanation-icon"><Check size={17} /></div><div><h2>Interpreting service status</h2><p>A failed request is unavailable, never healthy. A successful readiness response can report PostgreSQL and Redis together; without individual values the service cards say “Not exposed.” No worker or outbox health is inferred.</p><div className="health-key"><StatusLegend status="healthy" /><StatusLegend status="degraded" /><StatusLegend status="unavailable" /><StatusLegend status="not_exposed" /><StatusLegend status="not_configured" /><StatusLegend status="loading" /></div></div></Card>
  </>
}

function probeStatus(report: HealthReport | null | undefined, error: string | null | undefined, loading: boolean, expected: string): HealthStatus {
  if (loading) return 'loading'
  if (report?.status === expected) return 'healthy'
  if (report) return 'degraded'
  if (error) return 'unavailable'
  return 'not_configured'
}

function dependencyStatus(dependencies: Record<string, string> | undefined, name: string, loading: boolean): HealthStatus {
  if (loading) return 'loading'
  if (!dependencies || !(name in dependencies)) return 'not_exposed'
  return mapDependency(dependencies[name])
}

function mapDependency(value: string): HealthStatus {
  if (value === 'ok') return 'healthy'
  if (value === 'unavailable') return 'unavailable'
  return 'degraded'
}

function HealthCard({ name, icon, state, demoState, description, foot }: { name: string; icon: React.ReactNode; state: HealthStatus; demoState: string; description: string; foot: string }) {
  return <Card className="health-card"><div className="health-card-top"><span className="health-service-icon">{icon}</span>{demoMode ? <span className="health-state is-illustrative"><i />{demoState} · demo sample</span> : <StateLabel state={state} />}</div><h2>{name}</h2><p>{description}</p><div className="health-card-foot"><span>{foot}</span>{!demoMode && (state === 'healthy' ? <Check size={14} /> : state === 'unavailable' ? <WifiOff size={14} /> : <Clock3 size={14} />)}</div></Card>
}

function StateLabel({ state }: { state: HealthStatus }) {
  const labels: Record<HealthStatus, string> = { healthy: 'Healthy', degraded: 'Degraded', unavailable: 'Unavailable', not_exposed: 'Not exposed', not_configured: 'Not configured', loading: 'Loading', illustrative: 'Demo sample' }
  return <span className={`health-state is-${state.replace('_', '-')}`}><i />{labels[state]}</span>
}

function StatusLegend({ status }: { status: HealthStatus }) {
  return <span><i className={`health-dot ${status === 'healthy' ? 'healthy' : status === 'unavailable' ? 'down' : 'warning'}`} />{status === 'not_exposed' ? 'Not exposed' : status === 'not_configured' ? 'Not configured' : status[0].toUpperCase() + status.slice(1)}</span>
}
