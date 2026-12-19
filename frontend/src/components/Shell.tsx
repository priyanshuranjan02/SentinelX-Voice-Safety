import { useCallback, useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Activity, AlertOctagon, AudioLines, ChevronLeft, ChevronRight, CircleHelp, ClipboardList, Command, Gauge, Menu, Moon, Radio, Search, Shield, Sun, X } from 'lucide-react'
import { apiBaseUrl, demoMode } from '../services/api'
import { demoAggregates } from '../data/demo'
import { useOperatorSession } from '../auth/OperatorSession'

const navigation = [
  { label: 'Overview', path: '/', icon: Gauge },
  { label: 'Conversations', path: '/conversations', icon: AudioLines },
  { label: 'Policy violations', path: '/policy-violations', icon: Shield },
  { label: 'Risk intelligence', path: '/risk-intelligence', icon: Activity },
  { label: 'Incidents', path: '/incidents', icon: AlertOctagon, count: String(demoAggregates.activeIncidents) },
  { label: 'System health', path: '/system-health', icon: Radio },
  { label: 'Audit explorer', path: '/audit-explorer', icon: ClipboardList },
]

const pageTitles: Record<string, string> = {
  '/': 'Overview', '/conversations': 'Conversations', '/policy-violations': 'Policy violations',
  '/risk-intelligence': 'Risk intelligence', '/incidents': 'Incidents', '/system-health': 'System health', '/audit-explorer': 'Audit explorer',
}

export function Shell() {
  const { session, error: sessionError, logout } = useOperatorSession()
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [theme, setTheme] = useState<'dark' | 'light' | 'system'>(() => {
    const saved = localStorage.getItem('sentinelx-theme')
    return saved === 'dark' || saved === 'light' || saved === 'system' ? saved : 'system'
  })
  const location = useLocation()
  const navigate = useNavigate()
  const title = pageTitles[location.pathname] ?? 'Overview'
  const actualTheme = theme === 'system' ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : theme
  const focusSearch = useCallback(() => {
    navigate('/conversations')
    window.setTimeout(() => document.querySelector<HTMLInputElement>('[data-global-search]')?.focus(), 80)
  }, [navigate])
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!demoMode) return
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        focusSearch()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [focusSearch])
  useEffect(() => {
    if (theme !== 'system') return
    const preference = window.matchMedia('(prefers-color-scheme: dark)')
    const apply = () => { document.documentElement.dataset.theme = preference.matches ? 'dark' : 'light' }
    apply()
    preference.addEventListener('change', apply)
    return () => preference.removeEventListener('change', apply)
  }, [theme])
  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : theme === 'light' ? 'system' : 'dark'
    setTheme(next)
    document.documentElement.dataset.theme = next === 'system' ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : next
    localStorage.setItem('sentinelx-theme', next)
  }
  return <div className={`app-shell ${collapsed ? 'sidebar-collapsed' : ''}`}>
    {mobileOpen && <button aria-label="Close navigation" className="mobile-scrim" onClick={() => setMobileOpen(false)} />}
    <aside className={`sidebar ${mobileOpen ? 'mobile-open' : ''}`}>
      <div className="brand-row"><div className="brand-symbol"><span /><span /><span /></div><div className="brand-text"><b>sentinel<span>x</span></b><small>VOICE SAFETY</small></div><button className="mobile-close icon-button" aria-label="Close navigation" onClick={() => setMobileOpen(false)}><X size={18} /></button></div>
      <div className="workspace-switch"><div className="workspace-avatar">{demoMode ? 'N' : '—'}</div><div className="workspace-label"><strong>{demoMode ? 'Northstar workspace' : 'No tenant context'}</strong><small>{demoMode ? 'DEMO ENVIRONMENT' : 'NOT CONNECTED'}</small></div><ChevronRight size={15} /></div>
      <p className="nav-caption">MONITORING</p>
      <nav className="main-nav" aria-label="Main navigation">
        {navigation.map(({ label, path, icon: Icon, count }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMobileOpen(false)} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} title={collapsed ? label : undefined}>
          <Icon size={18} strokeWidth={1.8} /><span className="nav-label">{label}</span>{demoMode && count && <span className="nav-count">{count}</span>}
        </NavLink>)}
      </nav>
      <div className="sidebar-bottom">
        <a className="sidebar-help" href={`${apiBaseUrl}/docs`} target="_blank" rel="noreferrer" title="Open FastAPI documentation"><CircleHelp size={17} /><span className="nav-label">API documentation</span><span className="help-arrow">↗</span></a>
      <div className="sidebar-profile"><div className="profile-avatar">{demoMode ? 'SX' : session?.authenticated ? 'OP' : '—'}</div><div className="profile-label"><strong>{demoMode ? 'Demo operator' : session?.authenticated ? 'Authenticated operator' : 'No operator identity'}</strong><small>{demoMode ? 'Local preview · no identity' : session?.authenticated ? 'Tenant roles checked per request' : 'No active session'}</small></div>{!demoMode && session?.authenticated && <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={() => void logout().catch(() => undefined)}>↪</button>}</div>
      </div>
      <button className="collapse-toggle" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>{collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}<span>{collapsed ? '' : 'Collapse sidebar'}</span></button>
    </aside>
    <div className="main-column">
      <header className="topbar">
        <button className="mobile-menu icon-button" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu size={19} /></button>
        <div className="topbar-title"><span>CONTROL CENTER</span><b>{title}</b></div>
        <div className="header-tools">
          <button className="global-search" onClick={focusSearch} disabled={!demoMode} aria-label={demoMode ? 'Search conversations' : 'Conversation search unavailable'} title={demoMode ? 'Search illustrative conversations' : 'No conversation read API is configured'}><Search size={15} /><span>{demoMode ? 'Search conversations' : 'Search unavailable'}</span>{demoMode && <kbd><Command size={11} /> K</kbd>}</button>
          <span className="topbar-divider" />
          <button className="icon-button theme-toggle" onClick={toggleTheme} aria-label={`Theme: ${theme}. Switch to ${theme === 'dark' ? 'light' : theme === 'light' ? 'system' : 'dark'} theme`} title={`Theme: ${theme}`} >{actualTheme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button>
          <div className="header-avatar" title={demoMode ? 'Demo identity · not authenticated' : 'No operator identity configured'}>{demoMode ? 'SX' : '—'}</div>
        </div>
      </header>
      {demoMode && <div className="mode-banner"><span className="mode-pulse" />DEMO MODE <span className="mode-separator">/</span> Illustrative records only · not connected to monitored production data</div>}
      {!demoMode && <div className="mode-banner mode-connected"><span className="mode-pulse" />API MODE <span className="mode-separator">/</span> Only verified health endpoints are connected; operational records are unavailable</div>}
      {sessionError && !demoMode && <div className="session-error" role="alert">Operator session: {sessionError}</div>}
      <main className="page-content"><Outlet /></main>
      <footer className="app-footer"><span><span className="footer-mark">◈</span> SENTINELX <span className="footer-muted">CONTROL CENTER</span></span><span>Provider claims are evidence inputs · policy results remain bounded to available evidence</span><span>v1.0.0 <i /> Preview</span></footer>
    </div>
  </div>
}
