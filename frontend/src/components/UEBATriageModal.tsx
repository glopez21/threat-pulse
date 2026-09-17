/**
 * UEBATriageModal
 *
 * Triage workbench for UEBA anomaly detections. Mirrors the AlertTriageModal
 * UX: a review panel with the full detection details, a Status + Analyst
 * top row, free-text notes, and three outcomes — cancel, defer the detection
 * back to the L1 SOC analyst queue, or save & close the analysis.
 */

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  FiCheckCircle,
  FiClock,
  FiUser,
  FiTarget,
  FiShield,
} from 'react-icons/fi'
import Modal from './Modal'
import api from '../lib/api'
import { useAuthStore } from '../stores/auth'

export interface UEBADetectionWorkflow {
  id: string
  user_id: string
  timestamp: string
  score: number
  severity: 'low' | 'medium' | 'high' | 'critical'
  title: string
  detail?: string
  evidence?: Record<string, unknown> | unknown[] | null
  recommended_action?: string
  status: string
  rule_name?: string
  axis?: string
  analyst?: string | null
  analyst_notes?: string | null
  analyzed_at?: string | null
  assigned_to?: string | null
  assigned_at?: string | null
  resolved_at?: string | null
  deferred_at?: string | null
  deferred_to?: string | null
  reopened_at?: string | null
}

interface Props {
  isOpen: boolean
  detection: UEBADetectionWorkflow | null
  statusOptions?: { value: string; label: string }[]
  onAnalyze: (status: string, analyst: string, notes: string, assignee?: string) => void
  onDefer: (status: string, analyst: string, notes: string, deferTo: string) => void
  onClose: () => void
  isBusy: boolean
}

/**
 * Escalation tiers an L1 analyst can defer up to (not another L1 — the
 * deferrer IS L1). Recorded as ``deferred_to`` metadata on the detection.
 */
const DEFER_TARGETS = [
  { value: 'l2', label: 'L2 SOC' },
  { value: 'supervision', label: 'Supervision' },
  { value: 'engineer', label: 'Engineer' },
]

function deferLabel(value?: string): string {
  return DEFER_TARGETS.find((t) => t.value === value)?.label ?? value ?? ''
}

const severityColors: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-green-500/20 text-green-400 border-green-500/30',
}

const statusColors: Record<string, string> = {
  open: 'text-red-400 bg-red-500/10',
  triaged: 'text-yellow-400 bg-yellow-500/10',
  assigned: 'text-cyan-400 bg-cyan-500/10',
  resolving: 'text-blue-400 bg-blue-500/10',
  resolved: 'text-green-400 bg-green-500/10',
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

function evidenceEntries(evidence?: Record<string, unknown> | unknown[] | null): [string, unknown][] {
  if (!evidence) return []
  if (Array.isArray(evidence)) return evidence.map((v, i) => [`evidence[${i}]`, v])
  if (typeof evidence === 'object') {
    return Object.entries(evidence)
      .map(([k, v]) => [k, v] as [string, unknown])
      .sort((a, b) => Number(b[1] ?? 0) - Number(a[1] ?? 0))
  }
  return []
}

function DetectionDetails({ detection }: { detection: UEBADetectionWorkflow }) {
  const evidence = evidenceEntries(detection.evidence)

  const detailText = detection.detail || detection.recommended_action || ''

  return (
    <div className="bg-cyber-dark rounded-lg border border-cyber-primary/10 p-4 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <h3 className="text-base font-semibold text-gray-100 leading-snug">
            {detection.title === 'UEBA anomaly detected'
              ? 'Anomalous activity'
              : detection.title}
          </h3>
          <p className="text-sm text-gray-400">{detailText || 'No supporting detail recorded.'}</p>
          {detection.recommended_action && (
            <p className="text-xs text-cyber-primary">
              Recommended: {detection.recommended_action}
            </p>
          )}
        </div>
        <div className="flex flex-col items-end gap-1 shrink-0">
          <span className={`px-2 py-0.5 rounded text-xs border ${severityColors[detection.severity] || severityColors.medium}`}>
            {detection.severity.toUpperCase()}
          </span>
          <span className="font-mono text-lg text-gray-300">{detection.score.toFixed(3)}</span>
        </div>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-cyber-primary/10">
        <Detail label="User">
          <span className="flex items-center gap-1"><FiUser className="shrink-0" />{detection.user_id}</span>
        </Detail>
        <Detail label="Detected">
          <span className="flex items-center gap-1"><FiClock className="shrink-0" />{fmt(detection.timestamp)}</span>
        </Detail>
        <Detail label="Axis">
          <span className="flex items-center gap-1"><FiTarget className="shrink-0" />{detection.axis || 'n/a'}</span>
        </Detail>
        {detection.rule_name && <Detail label="Rule">{detection.rule_name}</Detail>}
        {detection.analyst && <Detail label="Analyst">{detection.analyst}</Detail>}
        {detection.assigned_to && <Detail label="Assigned To">{detection.assigned_to}</Detail>}
        {detection.status === 'deferred' && detection.deferred_at && (
          <Detail label={detection.deferred_to ? 'Deferred to' : 'Deferred'}>
            {fmt(detection.deferred_at)}
            {detection.deferred_to ? ` → ${deferLabel(detection.deferred_to)}` : ''}
          </Detail>
        )}
        {detection.resolved_at && <Detail label="Resolved">{fmt(detection.resolved_at)}</Detail>}
      </div>

      {evidence.length > 0 && (
        <div className="pt-2 border-t border-cyber-primary/10">
          <p className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">Key evidence</p>
          <div className="flex flex-wrap gap-1.5">
            {evidence.slice(0, 10).map(([k, v]) => (
              <span key={k} className="text-xs px-2 py-0.5 rounded bg-cyber-dark text-gray-300 border border-cyber-primary/10">
                {k.replace(/_/g, ' ')}: <span className="font-mono text-cyber-primary">{String(v)}</span>
              </span>
            ))}
          </div>
        </div>
      )}

      {detection.analyst_notes && (
        <p className="text-xs text-gray-500 italic border-l-2 border-cyber-primary/30 pl-2">
          Previous note: {detection.analyst_notes}
        </p>
      )}
    </div>
  )
}

export default function UEBATriageModal({
  isOpen,
  detection,
  statusOptions,
  onAnalyze,
  onDefer,
  onClose,
  isBusy,
}: Props) {
  const user = useAuthStore((s) => s.user)

  const { data: users } = useQuery<{ id: number; username: string }[]>({
    queryKey: ['ueba-analyst-users'],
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

  const canAssign = status === 'assigned'

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={`Triage Detection #${detection?.id ?? ''}`}
      icon={<FiCheckCircle />}
      size="lg"
    >
      <div className="space-y-4">
        <p className="text-sm text-gray-500">
          Review the anomaly, record your findings, and either save the analysis or defer it up to
          an escalated tier.
        </p>

        {detection && <DetectionDetails detection={detection} />}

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
              placeholder="Analyst to own this detection"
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
            placeholder="Document findings, indicators, and recommended actions..."
            className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
          />
        </div>

        {detection?.status && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-gray-500">Current:</span>
            <span className={`flex items-center gap-1 px-2 py-0.5 rounded ${statusColors[detection.status] || 'text-gray-400 bg-gray-500/10'}`}>
              <FiShield className="text-xs" />
              {detection.status}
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
      </div>
    </Modal>
  )
}