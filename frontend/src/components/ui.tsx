import { useEffect } from 'react'
import { Activity, AudioLines, CircleAlert, Clock3, FileClock, ShieldCheck, X } from 'lucide-react'
import { cn, titleCase } from '../lib/utils'

export function Card({ className, children, id }: { className?: string; children: React.ReactNode; id?: string }) {
  return <section id={id} className={cn('card', className)}>{children}</section>
}

export function CardHeading({ title, detail, action }: { title: string; detail?: string; action?: React.ReactNode }) {
  return <div className="card-heading"><div><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{action}</div>
}

export function Badge({ value, className = '' }: { value: string; className?: string }) {
  const normalized = value.toLowerCase().replaceAll('_', '-')
  return <span className={`badge badge-${normalized} ${className}`}>{titleCase(value)}</span>
}

export function PageHeader({ eyebrow, title, description, action }: { eyebrow?: string; title: string; description: string; action?: React.ReactNode }) {
  return <div className="page-header"><div>{eyebrow && <p className="eyebrow">{eyebrow}</p>}<h1>{title}</h1><p>{description}</p></div>{action && <div className="page-actions">{action}</div>}</div>
}

export function DemoNote({ children = 'Illustrative demo data — not live monitoring history.' }: { children?: React.ReactNode }) {
  return <div className="demo-note"><span className="demo-note-dot" />{children}</div>
}

export function Drawer({ title, subtitle, onClose, children }: { title: string; subtitle?: string; onClose: () => void; children: React.ReactNode }) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    document.body.style.overflow = 'hidden'
    return () => { window.removeEventListener('keydown', onKey); document.body.style.overflow = '' }
  }, [onClose])
  return <div className="drawer-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <aside className="drawer" role="dialog" aria-modal="true" aria-label={title}>
      <div className="drawer-head"><div><p className="eyebrow">Record detail</p><h2>{title}</h2>{subtitle && <p className="drawer-subtitle">{subtitle}</p>}</div><button className="icon-button" aria-label="Close details" onClick={onClose}><X size={18} /></button></div>
      <div className="drawer-body">{children}</div>
    </aside>
  </div>
}

export function DetailField({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="detail-field"><span>{label}</span><div>{children}</div></div>
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return <div className="empty-state"><span className="empty-mark">∅</span><strong>{title}</strong><p>{detail}</p></div>
}

export type CapabilityKind = 'conversations' | 'policy' | 'risk' | 'incidents' | 'audit'
export function CapabilityEmptyState({ kind, icon, title, detail, children }: { kind: CapabilityKind; icon: React.ReactNode; title: string; detail: string; children?: React.ReactNode }) {
  const companion = {
    conversations: <Clock3 size={16} />,
    policy: <CircleAlert size={16} />,
    risk: <Activity size={16} />,
    incidents: <ShieldCheck size={16} />,
    audit: <FileClock size={16} />,
  }[kind]
  const marker = {
    conversations: <AudioLines size={23} />,
    policy: <span className="capability-evidence-mark">EV</span>,
    risk: <Activity size={21} />,
    incidents: <span className="capability-lifecycle-mark"><i /><i /><i /></span>,
    audit: <FileClock size={20} />,
  }[kind]
  return <Card className={`capability-empty capability-empty-${kind}`}>
    <div className="capability-art" aria-hidden="true"><div className="capability-art-ring"><span>{icon}</span></div><div className="capability-art-companion">{companion}</div><div className="capability-art-track"><i /><i /><i /></div><div className="capability-art-lines"><i /><i /><i /><i /><i /></div><div className={`capability-art-marker marker-${kind}`}>{marker}</div></div>
    <div className="capability-empty-copy"><p className="eyebrow">READ API NOT AVAILABLE</p><h2>{title}</h2><p>{detail}</p>{children && <div className="capability-empty-extra">{children}</div>}</div>
  </Card>
}

export function SearchBox({ value, onChange, placeholder = 'Search records…', global = false }: { value: string; onChange: (value: string) => void; placeholder?: string; global?: boolean }) {
  return <label className="search-box"><span className="sr-only">{placeholder}</span><span className="search-icon">⌕</span><input data-global-search={global ? '' : undefined} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} /></label>
}

export function Select({ value, onChange, options, label }: { value: string; onChange: (value: string) => void; options: { value: string; label: string }[]; label: string }) {
  return <label className="select-label"><span className="sr-only">{label}</span><select value={value} onChange={(e) => onChange(e.target.value)}>{options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}</select></label>
}
