import { useCallback, useEffect, useMemo, useState } from 'react'

const API = import.meta.env.VITE_API_URL || '/api'
const LEVELS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const tone = {
  CRITICAL: { badge: 'border-red-500/30 bg-red-500/10 text-red-300', dot: 'bg-red-500', card: 'from-red-500/12 to-red-500/0' },
  HIGH: { badge: 'border-orange-500/30 bg-orange-500/10 text-orange-300', dot: 'bg-orange-500', card: 'from-orange-500/12 to-orange-500/0' },
  MEDIUM: { badge: 'border-amber-500/30 bg-amber-500/10 text-amber-300', dot: 'bg-amber-400', card: 'from-amber-500/12 to-amber-500/0' },
  LOW: { badge: 'border-sky-500/30 bg-sky-500/10 text-sky-300', dot: 'bg-sky-400', card: 'from-sky-500/12 to-sky-500/0' },
  INFO: { badge: 'border-slate-500/30 bg-slate-500/10 text-slate-300', dot: 'bg-slate-400', card: 'from-slate-500/12 to-slate-500/0' },
}

function ShieldLogo() {
  return (
    <div className="relative flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/10 shadow-glow">
      <svg viewBox="0 0 24 24" className="h-6 w-6 text-cyan-300" fill="none" stroke="currentColor" strokeWidth="1.7">
        <path d="M12 3 4.5 6v5.4c0 4.7 3.1 8.7 7.5 10.1 4.4-1.4 7.5-5.4 7.5-10.1V6L12 3Z" />
        <path d="m8.5 12 2.2 2.2 4.8-5" />
      </svg>
      <span className="absolute -right-1 -top-1 h-3 w-3 rounded-full border-2 border-[#070b14] bg-emerald-400" />
    </div>
  )
}

function SeverityBadge({ level }) {
  const current = tone[level] || tone.INFO
  return <span className={`inline-flex rounded-md border px-2 py-1 text-[11px] font-semibold tracking-wider ${current.badge}`}>{level}</span>
}

function StatCard({ level, count }) {
  const current = tone[level]
  return (
    <div className={`relative overflow-hidden rounded-2xl border border-white/5 bg-gradient-to-br ${current.card} p-5`}>
      <div className="absolute right-3 top-3 h-16 w-16 rounded-full bg-white/[0.02] blur-2xl" />
      <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-slate-400">
        <span className={`h-2 w-2 rounded-full ${current.dot}`} /> {level}
      </div>
      <div className="mt-3 text-3xl font-bold text-white">{count ?? 0}</div>
      <div className="mt-1 text-xs text-slate-500">dernières 24 heures</div>
    </div>
  )
}

function formatDate(value) {
  if (!value) return '—'
  return new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(value))
}

function DetailPanel({ alert, onClose, onStatusChange }) {
  if (!alert) return null
  const triage = alert.triage || {}
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-sm" onMouseDown={onClose}>
      <aside className="h-full w-full max-w-2xl overflow-y-auto border-l border-white/10 bg-[#0a101c] p-6 shadow-2xl" onMouseDown={(event) => event.stopPropagation()}>
        <div className="flex items-start justify-between gap-4">
          <div>
            <div className="mb-3 flex items-center gap-2"><SeverityBadge level={alert.rule_severity} /><span className="font-mono text-xs text-slate-500">{alert.rule_id}</span></div>
            <h2 className="text-2xl font-semibold text-white">{alert.rule_title}</h2>
            <p className="mt-2 text-sm text-slate-400">{formatDate(alert.timestamp)} · {alert.source_ip || 'source inconnue'}</p>
          </div>
          <button onClick={onClose} className="rounded-lg border border-white/10 px-3 py-2 text-slate-400 hover:bg-white/5 hover:text-white">✕</button>
        </div>

        <div className="mt-6 grid gap-3 sm:grid-cols-3">
          <Info label="Statut" value={alert.status} />
          <Info label="Source" value={alert.source_type} />
          <Info label="Utilisateur" value={alert.user || '—'} />
        </div>

        <section className="mt-6 rounded-2xl border border-cyan-400/15 bg-cyan-400/[0.045] p-5">
          <div className="flex items-center justify-between gap-3">
            <h3 className="font-semibold text-cyan-200">Analyse LLM</h3>
            <span className="rounded-full border border-white/10 bg-black/20 px-3 py-1 text-xs text-slate-400">{triage.provider || 'en attente'}</span>
          </div>
          {alert.triage ? (
            <div className="mt-4 space-y-4 text-sm">
              <div><Label>Résumé</Label><p className="mt-1 leading-6 text-slate-200">{triage.summary}</p></div>
              <div><Label>Type d’attaque</Label><p className="mt-1 text-slate-200">{triage.attack_type} {triage.mitre_id && <span className="ml-2 font-mono text-cyan-300">{triage.mitre_id}</span>}</p></div>
              <div><Label>Recommandation</Label><p className="mt-1 leading-6 text-slate-200">{triage.recommendation}</p></div>
              <div className="flex flex-wrap gap-4 text-xs text-slate-400"><span>Confiance <b className="text-white">{triage.confidence}%</b></span><span>Risque faux positif <b className="text-white">{triage.false_positive_risk}</b></span></div>
            </div>
          ) : <p className="mt-4 text-sm text-slate-400">Le triage est en cours. Le panneau se mettra à jour automatiquement.</p>}
        </section>

        <section className="mt-6">
          <Label>Log brut</Label>
          <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded-xl border border-white/10 bg-black/25 p-4 font-mono text-xs leading-6 text-slate-300">{alert.raw_log}</pre>
        </section>

        <section className="mt-6">
          <Label>Métadonnées</Label>
          <pre className="mt-2 overflow-x-auto rounded-xl border border-white/10 bg-black/25 p-4 font-mono text-xs leading-6 text-slate-300">{JSON.stringify(alert.metadata, null, 2)}</pre>
        </section>

        <div className="mt-7 flex flex-wrap gap-2">
          {['acknowledged', 'closed'].map((status) => (
            <button key={status} onClick={() => onStatusChange(alert.id, status)} className="rounded-lg border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">
              Marquer {status === 'closed' ? 'fermée' : 'acquittée'}
            </button>
          ))}
        </div>
      </aside>
    </div>
  )
}

function Label({ children }) { return <div className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">{children}</div> }
function Info({ label, value }) { return <div className="rounded-xl border border-white/5 bg-white/[0.025] p-3"><Label>{label}</Label><div className="mt-1 truncate text-sm text-slate-200">{value}</div></div> }

export default function App() {
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState({ alerts: {} })
  const [severity, setSeverity] = useState('ALL')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState(null)
  const [loading, setLoading] = useState(true)
  const [message, setMessage] = useState('')

  const query = useMemo(() => {
    const params = new URLSearchParams({ limit: '100' })
    if (severity !== 'ALL') params.set('severity', severity)
    if (search.trim()) params.set('search', search.trim())
    return params.toString()
  }, [severity, search])

  const refresh = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const [alertsResponse, statsResponse] = await Promise.all([
        fetch(`${API}/alerts?${query}`),
        fetch(`${API}/stats?hours=24`),
      ])
      if (!alertsResponse.ok || !statsResponse.ok) throw new Error('API indisponible')
      const alertData = await alertsResponse.json()
      const statData = await statsResponse.json()
      setAlerts(alertData.items)
      setStats(statData)
      if (selected) {
        const fresh = alertData.items.find((item) => item.id === selected.id)
        if (fresh) setSelected(fresh)
      }
      setMessage('')
    } catch (error) {
      setMessage(error.message)
    } finally {
      setLoading(false)
    }
  }, [query, selected?.id])

  useEffect(() => { refresh() }, [query])
  useEffect(() => {
    const timer = setInterval(() => refresh(true), 5000)
    return () => clearInterval(timer)
  }, [refresh])

  async function seedDemo() {
    setMessage('Chargement des événements de démonstration…')
    const response = await fetch(`${API}/demo/seed`, { method: 'POST' })
    if (!response.ok) { setMessage('Impossible de charger la démo'); return }
    setMessage('Événements injectés. Détection et triage en cours…')
    setTimeout(() => refresh(), 1700)
  }

  async function changeStatus(id, status) {
    await fetch(`${API}/alerts/${id}/status`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status }) })
    setSelected((current) => current ? { ...current, status } : current)
    refresh(true)
  }

  return (
    <div className="grid-bg min-h-screen">
      <header className="border-b border-white/[0.06] bg-[#070b14]/85 backdrop-blur-xl">
        <div className="mx-auto flex max-w-[1500px] items-center justify-between gap-4 px-5 py-4 lg:px-8">
          <div className="flex items-center gap-3"><ShieldLogo /><div><div className="text-lg font-bold tracking-tight text-white">SOC<span className="text-cyan-300">-AI</span></div><div className="text-[11px] uppercase tracking-[0.22em] text-slate-500">Security Operations Center</div></div></div>
          <div className="flex items-center gap-3">
            <div className="hidden items-center gap-2 rounded-full border border-emerald-400/15 bg-emerald-400/[0.06] px-3 py-1.5 text-xs text-emerald-300 sm:flex"><span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" /> Pipeline actif</div>
            <button onClick={seedDemo} className="rounded-xl bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300">Charger une démo</button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1500px] px-5 py-7 lg:px-8">
        <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
          <div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">Vue opérationnelle</p><h1 className="mt-1 text-3xl font-semibold tracking-tight text-white">Tableau de bord des alertes</h1><p className="mt-2 text-sm text-slate-400">Détection Sigma, qualification MITRE ATT&CK et recommandations assistées par IA.</p></div>
          <div className="text-sm text-slate-500">{stats.total_events || 0} événements analysés · {stats.total_alerts || 0} alertes</div>
        </div>

        <section className="mt-7 grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((level) => <StatCard key={level} level={level} count={stats.alerts?.[level]} />)}
        </section>

        <section className="mt-7 overflow-hidden rounded-2xl border border-white/[0.07] bg-[#0a101c]/85 shadow-2xl shadow-black/20 backdrop-blur">
          <div className="flex flex-col gap-3 border-b border-white/[0.06] p-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap gap-2">
              {LEVELS.map((level) => <button key={level} onClick={() => setSeverity(level)} className={`rounded-lg border px-3 py-2 text-xs font-semibold transition ${severity === level ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-200' : 'border-white/[0.07] bg-white/[0.02] text-slate-400 hover:bg-white/[0.05]'}`}>{level === 'ALL' ? 'TOUTES' : level}</button>)}
            </div>
            <div className="flex gap-2">
              <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="IP, utilisateur, règle…" className="min-w-0 rounded-lg border border-white/[0.08] bg-black/20 px-3 py-2 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-cyan-400/30 sm:w-64" />
              <a href={`${API}/export${severity !== 'ALL' ? `?severity=${severity}` : ''}`} className="rounded-lg border border-white/[0.08] bg-white/[0.03] px-3 py-2 text-sm text-slate-300 hover:bg-white/[0.07]">Export JSON</a>
            </div>
          </div>

          {message && <div className="border-b border-white/[0.06] bg-cyan-400/[0.04] px-4 py-3 text-sm text-cyan-200">{message}</div>}

          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left">
              <thead className="bg-black/10 text-[11px] uppercase tracking-[0.13em] text-slate-500"><tr><th className="px-5 py-3">Criticité</th><th className="px-5 py-3">Détection</th><th className="px-5 py-3">Source</th><th className="px-5 py-3">Utilisateur</th><th className="px-5 py-3">Horodatage</th><th className="px-5 py-3">Confiance</th><th className="px-5 py-3">Statut</th></tr></thead>
              <tbody className="divide-y divide-white/[0.045]">
                {alerts.map((alert) => (
                  <tr key={alert.id} onClick={() => setSelected(alert)} className="cursor-pointer transition hover:bg-white/[0.025]">
                    <td className="px-5 py-4"><SeverityBadge level={alert.rule_severity} /></td>
                    <td className="px-5 py-4"><div className="font-medium text-slate-100">{alert.rule_title}</div><div className="mt-1 font-mono text-xs text-slate-600">{alert.rule_id}</div></td>
                    <td className="px-5 py-4 font-mono text-sm text-slate-300">{alert.source_ip || '—'}</td>
                    <td className="px-5 py-4 text-sm text-slate-400">{alert.user || '—'}</td>
                    <td className="px-5 py-4 text-sm text-slate-400">{formatDate(alert.timestamp)}</td>
                    <td className="px-5 py-4 text-sm text-slate-300">{alert.triage ? `${alert.triage.confidence}%` : <span className="text-slate-600">en cours</span>}</td>
                    <td className="px-5 py-4"><span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-xs text-slate-400">{alert.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {!loading && alerts.length === 0 && <div className="px-6 py-20 text-center"><div className="text-lg font-medium text-slate-300">Aucune alerte</div><p className="mt-2 text-sm text-slate-500">Ajoutez des logs dans ./logs ou chargez la démonstration.</p></div>}
          {loading && <div className="px-6 py-20 text-center text-sm text-slate-500">Chargement des alertes…</div>}
        </section>
      </main>
      <DetailPanel alert={selected} onClose={() => setSelected(null)} onStatusChange={changeStatus} />
    </div>
  )
}
