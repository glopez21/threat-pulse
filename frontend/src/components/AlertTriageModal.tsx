/**
 * AlertTriageModal
 *
 * Dedicated triage workbench for the Alerting console. Unlike the generic
 * AnalyzeForwardModal, this surfaces the full alert details in a review panel
 * and gives an analyst three concrete outcomes: save the analysis, defer the
 * alert back to the L1 SOC analyst queue, or (in forward mode) escalate it to
 * the Augur tier-2 hub.
 */

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  FiCheckCircle,
  FiSend,
  FiClock,
  FiUser,
  FiTag,
  FiShield,
  FiZap,
} from 'react-icons/fi'
import Modal from './Modal'
import api from '../lib/api'
import { useAuthStore } from '../stores/auth'
import type { AlertRecord, AlertSeverity } from '../types/api'

interface Props {
  isOpen: boolean
  mode: 'analyze' | 'forward'
  alert: AlertRecord | null
  statusOptions?: { value: string; label: string }[]
  onAnalyze: (status: string, analyst: string, notes: string, assignee?: string) => void
  onDefer: (status: string, analyst: string, notes: string, deferTo: string) => void
  onForward: (analyst: string, notes: string) => void
  onClose: () => void
  isBusy: boolean
}

/**
 * Escalation tiers an L1 analyst can defer up to (not another L1 — the
 * deferrer IS L1). Recorded as ``deferred_to`` metadata on the alert.
 */
const DEFER_TARGETS = [
  { value: 'l2', label: 'L2 SOC' },
  { value: 'supervision', label: 'Supervision' },
  { value: 'engineer', label: 'Engineer' },
]

function deferLabel(value?: string): string {
  return DEFER_TARGETS.find((t) => t.value === value)?.label ?? value ?? ''
}

const severityColors: Record<AlertSeverity, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-400 border-green-500/30',
  info: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
}

const statusColors: Record<string, string> = {
  new: 'text-red-400 bg-red-500/10',
  open: 'text-red-400 bg-red-500/10',
  triaged: 'text-yellow-400 bg-yellow-500/10',
  assigned: 'text-cyan-400 bg-cyan-500/10',
  resolving: 'text-blue-400 bg-blue-500/10',
  resolved: 'text-green-400 bg-green-500/10',
  escalated: 'text-orange-400 bg-orange-500/10',
  in_augur: 'text-purple-400 bg-purple-500/10',
  closed_by_augur: 'text-green-400 bg-green-500/10',
  reopened: 'text-red-400 bg-red-500/10',
  deferred: 'text-amber-400 bg-amber-500/10',
}

function fmt(ts?: string): string {
  if (!ts) return '—'
  return new Date(ts).toLocaleString()
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-[10px] uppercase tracking-wide text-gray-500">{label}</span>
      <span className="text-xs text-gray-300 break-words">{children}</span>
    </div>
  )
}

function AlertDetails({ alert }: { alert: AlertRecord }) {
  const metadata = alert.metadata || {}
  const mitre = Array.isArray(metadata.mitre_techniques)
    ? (metadata.mitre_techniques as string[])
    : []
  const killChain = typeof metadata.kill_chain_stage === 'string'
    ? (metadata.kill_chain_stage as string)
    : undefined
  const tags = Array.isArray(metadata.tags) ? (metadata.tags as string[]) : []

  return (
    <div className="bg-cyber-dark rounded-lg border border-cyber-primary/10 p-4 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <h3 className="text-base font-semibold text-gray-100 leading-snug">{alert.title}</h3>
          <p className="text-sm text-gray-400">{alert.message}</p>
        </div>
        <span className={`shrink-0 px-2 py-0.5 rounded text-xs border ${severityColors[alert.severity]}`}>
          {alert.severity.toUpperCase()}
        </span>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-cyber-primary/10">
        <Detail label="Source">
          <span className="flex items-center gap-1"><FiTag className="shrink-0" />{alert.source || '—'}</span>
        </Detail>
        <Detail label="Source IP">
          <span className="font-mono text-orange-300">{alert.source_ip || '—'}</span>
        </Detail>
        <Detail label="User">
          <span className="flex items-center gap-1"><FiUser className="shrink-0" />{alert.user || '—'}</span>
        </Detail>
        <Detail label="Created">
          <span className="flex items-center gap-1"><FiClock className="shrink-0" />{fmt(alert.created_at)}</span>
        </Detail>
        <Detail label="First seen">{fmt(alert.first_seen_at)}</Detail>
        <Detail label="Last seen">{fmt(alert.last_seen_at)}</Detail>
        {(alert.occurrence_count ?? 0) > 1 && (
          <Detail label="Occurrences">x{alert.occurrence_count}</Detail>
        )}
        {alert.assigned_to && <Detail label="Assigned To">{alert.assigned_to}</Detail>}
        {alert.analyst && <Detail label="Analyst">{alert.analyst}</Detail>}
        {alert.status === 'deferred' && alert.deferred_at && (
          <Detail label={alert.deferred_to ? 'Deferred to' : 'Deferred'}>
            {fmt(alert.deferred_at)}
            {alert.deferred_to ? ` → ${deferLabel(alert.deferred_to)}` : ''}
          </Detail>
        )}
        {alert.augur_case_id && (
          <Detail label="Augur Case">
            {alert.augur_case_url ? (
              <a href={alert.augur_case_url} target="_blank" rel="noreferrer" className="text-cyber-secondary underline">
                {alert.augur_case_id}
              </a>
            ) : (
              alert.augur_case_id
            )}
          </Detail>
        )}
      </div>

      {(mitre.length > 0 || killChain || tags.length > 0) && (
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-cyber-primary/10">
          {killChain && (
            <span className="flex items-center gap-1 px-2 py-0.5 rounded text-[11px] bg-cyber-primary/10 text-cyber-primary border border-cyber-primary/30">
              <FiZap className="text-xs" />
              {killChain}
            </span>
          )}
          {mitre.map((t) => (
            <span
              key={t}
              className="px-2 py-0.5 rounded text-[11px] bg-purple-500/10 text-purple-400 border border-purple-500/30"
            >
              MITRE: {t}
            </span>
          ))}
          {tags.map((t) => (
            <span
              key={t}
              className="px-2 py-0.5 rounded text-[11px] bg-gray-500/10 text-gray-400 border border-gray-500/30"
            >
              {t}
            </span>
          ))}
        </div>
      )}

      {alert.analyst_notes && (
        <p className="text-xs text-gray-500 italic border-l-2 border-cyber-primary/30 pl-2">
          Previous note: {alert.analyst_notes}
        </p>
      )}
    </div>
  )
}

export default function AlertTriageModal({
  isOpen,
  mode,
  alert,
  statusOptions,
  onAnalyze,
  onDefer,
  onForward,
  onClose,
  isBusy,
}: Props) {
  const user = useAuthStore((s) => s.user)

  const { data: users } = useQuery<{ id: number; username: string }[]>({
    queryKey: ['alerting-analyst-users'],
    queryFn: async () => {
      const res = await api.get('/api/auth/users')
      return res.data
    },
    enabled: isOpen,
    staleTime: 60_000,
  })
  const analystOptions = (users ?? []).map((u) => u.username)
  const defaultAnalyst = user?.username ?? (analystOptions[0] ?? 'unknown')

  const defaultStatus =
    statusOptions && statusOptions.length > 0 ? statusOptions[0].value : 'triaged'

  const [status, setStatus] = useState(defaultStatus)
  const [analyst, setAnalyst] = useState(defaultAnalyst)
  const [notes, setNotes] = useState('')
  const [assignee, setAssignee] = useState('')
  const [deferTarget, setDeferTarget] = useState(DEFER_TARGETS[0].value)

  const title = mode === 'analyze' ? `Triage Alert #${alert?.id ?? ''}` : `Escalate Alert #${alert?.id ?? ''}`
  const Icon = mode === 'analyze' ? FiCheckCircle : FiSend

  const canAssign = status === 'assigned'

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      icon={<Icon />}
      size="lg"
    >
      <div className="space-y-4">
        <p className="text-sm text-gray-500">
          {mode === 'analyze'
            ? 'Review the alert, record your findings, and either save the analysis or defer it up to an escalated tier.'
            : 'Forward this alert to the Augur tier-2 hub for deeper analysis.'}
        </p>

        {/* Central review panel with full alert details */}
        {alert && <AlertDetails alert={alert} />}

        {mode === 'analyze' ? (
          <>
            {/* Top row: status + analyst side by side */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-sm text-gray-400 mb-2">Status</label>
                <select
                  value={status}
                  onChange={(e) => {
                    setStatus(e.target.value)
                    if (e.target.value !== 'assigned') setAssignee('')
                  }}
                  className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
                >
                  {(statusOptions ?? []).map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-sm text-gray-400 mb-2">Analyst</label>
                {analystOptions.length > 0 ? (
                  <select
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
                  >
                    {analystOptions.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    placeholder="Analyst name"
                    className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
                  />
                )}
              </div>
            </div>

            {canAssign && (
              <div>
                <label className="block text-sm text-gray-400 mb-2">Assignee</label>
                <input
                  type="text"
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  placeholder="Analyst to own this alert"
                  className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
                  required
                />
              </div>
            )}

            <div>
              <label className="block text-sm text-gray-400 mb-2">Notes — findings & next steps</label>
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={4}
                placeholder="Document findings, indicators, playbook steps, and recommended actions..."
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>

            {alert?.status && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-gray-500">Current:</span>
                <span className={`flex items-center gap-1 px-2 py-0.5 rounded ${statusColors[alert.status] || 'text-gray-400 bg-gray-500/10'}`}>
                  <FiShield className="text-xs" />
                  {alert.status}
                </span>
              </div>
            )}

            <div>
              <label className="block text-sm text-gray-400 mb-2">
                Defer to escalated tier
              </label>
              <div className="flex gap-2">
                {DEFER_TARGETS.map((t) => (
                  <button
                    key={t.value}
                    type="button"
                    onClick={() => setDeferTarget(t.value)}
                    className={`flex-1 px-3 py-1.5 rounded text-xs border transition-colors ${
                      deferTarget === t.value
                        ? 'bg-amber-500/20 border-amber-500/50 text-amber-300'
                        : 'bg-cyber-dark border-cyber-primary/10 text-gray-400 hover:text-gray-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={isBusy}
                className="flex-1 px-4 py-2 bg-cyber-dark rounded-lg text-gray-300 hover:bg-cyber-primary/10 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => onDefer('deferred', analyst, notes, deferTarget)}
                disabled={isBusy}
                className="flex-1 px-4 py-2 bg-amber-500/15 border border-amber-500/40 text-amber-400 rounded-lg hover:bg-amber-500/25 disabled:opacity-50"
              >
                Defer to {deferLabel(deferTarget)}
              </button>
              <button
                type="button"
                onClick={() => onAnalyze(status, analyst, notes, canAssign ? assignee : undefined)}
                disabled={isBusy || (canAssign && !assignee)}
                className="flex-1 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-50"
              >
                {isBusy ? 'Saving...' : 'Save & Close Analysis'}
              </button>
            </div>
          </>
        ) : (
          <>
            <div>
              <label className="block text-sm text-gray-400 mb-2">Notes — escalation context for Augur</label>
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={4}
                placeholder="Why does this need tier-2 attention? Include evidence and context..."
                className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
              />
            </div>

            {alert?.status && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-gray-500">Current:</span>
                <span className={`px-2 py-0.5 rounded ${statusColors[alert.status] || 'text-gray-400 bg-gray-500/10'}`}>
                  {alert.status}
                </span>
              </div>
            )}

            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                disabled={isBusy}
                className="flex-1 px-4 py-2 bg-cyber-dark rounded-lg text-gray-300 hover:bg-cyber-primary/10 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => onForward(analyst, notes)}
                disabled={isBusy}
                className="flex-1 px-4 py-2 bg-cyber-secondary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-50"
              >
                {isBusy ? 'Forwarding...' : 'Forward to Augur'}
              </button>
            </div>
          </>
        )}
      </div>
    </Modal>
  )
}