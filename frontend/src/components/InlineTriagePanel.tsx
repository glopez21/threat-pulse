/**
 * InlineTriagePanel
 *
 * Compact in-row triage editor for the alerting console queue. Lets an
 * analyst decide directly in the row — analyze/assign, defer up to an
 * escalated tier, or forward to Augur — instead of routing every decision
 * behind a modal click-through.
 */

import { useState } from 'react'
import { FiCheckCircle, FiSend } from 'react-icons/fi'
import { DEFER_TARGETS, deferLabel } from '../lib/triage'
import type { AlertRecord } from '../types/api'

interface Props {
  mode: 'analyze' | 'forward'
  alert: AlertRecord
  statusOptions: { value: string; label: string }[]
  analystOptions: string[]
  defaultAnalyst: string
  busy: boolean
  onCancel: () => void
  onAnalyze: (status: string, analyst: string, notes: string, assignee?: string) => void
  onDefer: (analyst: string, notes: string, deferTo: string) => void
  onForward: (analyst: string, notes: string) => void
}

export default function InlineTriagePanel({
  mode,
  alert,
  statusOptions,
  analystOptions,
  defaultAnalyst,
  busy,
  onCancel,
  onAnalyze,
  onDefer,
  onForward,
}: Props) {
  const [status, setStatus] = useState(statusOptions[0]?.value ?? 'triaged')
  const [analyst, setAnalyst] = useState(defaultAnalyst)
  const [notes, setNotes] = useState('')
  const [assignee, setAssignee] = useState('')
  const [deferTarget, setDeferTarget] = useState(DEFER_TARGETS[0].value)

  const canAssign = status === 'assigned'

  return (
    <div className="mt-3 pt-3 border-t border-cyber-primary/10 space-y-3">
      {mode === 'analyze' && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
          <div>
            <label className="block text-[10px] uppercase tracking-wide text-gray-500 mb-1">
              Status
            </label>
            <select
              value={status}
              onChange={(e) => {
                setStatus(e.target.value)
                if (e.target.value !== 'assigned') setAssignee('')
              }}
              className="w-full px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded text-xs text-gray-200"
            >
              {statusOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase tracking-wide text-gray-500 mb-1">
              Analyst
            </label>
            {analystOptions.length > 0 ? (
              <select
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
                className="w-full px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded text-xs text-gray-200"
              >
                {analystOptions.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            ) : (
              <input
                type="text"
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
                placeholder="Analyst name"
                className="w-full px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded text-xs text-gray-200"
              />
            )}
          </div>
          {canAssign ? (
            <div>
              <label className="block text-[10px] uppercase tracking-wide text-gray-500 mb-1">
                Assignee
              </label>
              <input
                type="text"
                value={assignee}
                onChange={(e) => setAssignee(e.target.value)}
                placeholder="Analyst to own this alert"
                className="w-full px-2 py-1.5 bg-cyber-dark border border-cyber-primary/20 rounded text-xs text-gray-200"
                required
              />
            </div>
          ) : (
            <div>
              <label className="block text-[10px] uppercase tracking-wide text-gray-500 mb-1">
                Current
              </label>
              <span className="inline-block px-2 py-1.5 rounded text-xs bg-gray-500/10 text-gray-400">
                {alert.status || 'open'}
              </span>
            </div>
          )}
          <div>
            <label className="block text-[10px] uppercase tracking-wide text-gray-500 mb-1">
              Defer to tier
            </label>
            <div className="flex gap-1">
              {DEFER_TARGETS.map((t) => (
                <button
                  key={t.value}
                  type="button"
                  onClick={() => setDeferTarget(t.value)}
                  className={`flex-1 px-2 py-1.5 rounded text-[11px] border transition-colors ${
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
        </div>
      )}

      <div>
        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          rows={2}
          placeholder={
            mode === 'forward'
              ? 'Escalation context for Augur — evidence, impact, recommended actions...'
              : 'Findings & next steps — indicators, playbook steps, owner...'
          }
          className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-sm text-gray-200"
        />
      </div>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onCancel}
          disabled={busy}
          className="px-3 py-1.5 bg-cyber-dark rounded-lg text-xs text-gray-300 hover:bg-cyber-primary/10 disabled:opacity-50"
        >
          Cancel
        </button>
        {mode === 'analyze' ? (
          <>
            <button
              type="button"
              onClick={() => onDefer(analyst, notes, deferTarget)}
              disabled={busy}
              className="px-3 py-1.5 bg-amber-500/15 border border-amber-500/40 text-amber-400 rounded-lg text-xs hover:bg-amber-500/25 disabled:opacity-50"
            >
              Defer to {deferLabel(deferTarget)}
            </button>
            <button
              type="button"
              onClick={() => onAnalyze(status, analyst, notes, canAssign ? assignee : undefined)}
              disabled={busy || (canAssign && !assignee)}
              className="flex items-center gap-1 px-3 py-1.5 bg-cyber-primary text-cyber-dark rounded-lg text-xs hover:opacity-90 disabled:opacity-50"
            >
              <FiCheckCircle />
              {busy ? 'Saving...' : 'Save'}
            </button>
          </>
        ) : (
          <button
            type="button"
            onClick={() => onForward(analyst, notes)}
            disabled={busy}
            className="flex items-center gap-1 px-3 py-1.5 bg-cyber-secondary text-cyber-dark rounded-lg text-xs hover:opacity-90 disabled:opacity-50"
          >
            <FiSend />
            {busy ? 'Forwarding...' : 'Forward to Augur'}
          </button>
        )}
      </div>
    </div>
  )
}