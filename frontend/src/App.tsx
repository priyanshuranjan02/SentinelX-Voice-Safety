import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { Shell } from './components/Shell'
import { OperatorRoute } from './auth/OperatorSession'

const Overview = lazy(() => import('./pages/Overview'))
const Conversations = lazy(() => import('./pages/Conversations'))
const PolicyViolations = lazy(() => import('./pages/PolicyViolations'))
const RiskIntelligence = lazy(() => import('./pages/RiskIntelligence'))
const Incidents = lazy(() => import('./pages/Incidents'))
const SystemHealth = lazy(() => import('./pages/SystemHealth'))
const AuditExplorer = lazy(() => import('./pages/AuditExplorer'))

export default function App() {
  return <Suspense fallback={<div className="route-loading" role="status">Loading control center…</div>}><Routes><Route element={<Shell />}>
    <Route index element={<Overview />} />
    <Route path="conversations" element={<OperatorRoute><Conversations /></OperatorRoute>} />
    <Route path="policy-violations" element={<OperatorRoute><PolicyViolations /></OperatorRoute>} />
    <Route path="risk-intelligence" element={<OperatorRoute><RiskIntelligence /></OperatorRoute>} />
    <Route path="incidents" element={<OperatorRoute><Incidents /></OperatorRoute>} />
    <Route path="system-health" element={<SystemHealth />} />
    <Route path="audit-explorer" element={<OperatorRoute><AuditExplorer /></OperatorRoute>} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Route></Routes></Suspense>
}
