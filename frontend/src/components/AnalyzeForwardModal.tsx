/**
 * AnalyzeForwardModal
 *
 * Reusable analyst workflow modal. Lets an analyst triage a security item on any
 * ThreatPulse surface and optionally forward it to the Augur tier-2 hub.
 *
 * Modes:
 *  - "analyze": set status + analyst + notes (PATCH .../analyze)
 *  - "forward": forward to Augur with notes (POST .../forward-augur)
 */

import { useState } from 'react'
import Modal from './Modal'
import { useAuthStore } from '../stores/auth'
import { FiCheckCircle, FiSend } from 'react-icons/fi'

interface Props {
  isOpen: boolean
  mode: 'analyze' | 'forward'
  itemLabel: string
  currentStatus?: string
  onAnalyze: (status: string, analyst: string, notes: string) => void
  onForward: (analyst: string, notes: string) => void
  onClose: () => void
  isBusy: boolean
}

const statusColors: Record<string, string> = {
  open: 'text-red-400 bg-red-500/10',
  in_review: 'text-yellow-400 bg-yellow-500/10',
  analyzed: 'text-cyber-primary bg-cyber-primary/10',
  resolved: 'text-green-400 bg-green-500/10',
  acknowledged: 'text-blue-400 bg-blue-500/10',
  fixed: 'text-cyber-primary bg-cyber-primary/10',
  ignored: 'text-gray-400 bg-gray-500/10',
}

export default function AnalyzeForwardModal({
  isOpen,
  mode,
  itemLabel,
  currentStatus,
  onAnalyze,
  onForward,
  onClose,
  isBusy,
}: Props) {
  const user = useAuthStore((s) => s.user)
  const defaultAnalyst = user?.username || 'unknown'

  const [status, setStatus] = useState('analyzed')
  const [analyst, setAnalyst] = useState(defaultAnalyst)
  const [notes, setNotes] = useState('')

  const title = mode === 'analyze'
    ? `Analyze ${itemLabel}`
    : `Forward to Augur`

  const Icon = mode === 'analyze' ? FiCheckCircle : FiSend

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      icon={<Icon />}
      size="md"
    >
      <div className="space-y-4">
        <p className="text-sm text-gray-500">
          {mode === 'analyze'
            ? 'Record the analyst triage with an outcome and notes.'
            : 'Forward this item to the Augur tier-2 hub for deeper analysis.'}
        </p>

        {mode === 'forward' && currentStatus && currentStatus !== 'analyzed' && (
          <p className="text-xs text-yellow-400 bg-yellow-500/10 border border-yellow-500/20 rounded px-3 py-2">
            Tip: Analyzing first (status=analyzed) is recommended before forwarding.
          </p>
        )}

        {mode === 'analyze' && (
          <div>
            <label className="block text-sm text-gray-400 mb-2">Status</label>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
            >
              <option value="open">Open</option>
              <option value="in_review">In Review</option>
              <option value="analyzed">Analyzed</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        )}

        <div>
          <label className="block text-sm text-gray-400 mb-2">Analyst</label>
          <input
            type="text"
            value={analyst}
            onChange={(e) => setAnalyst(e.target.value)}
            placeholder="Analyst name"
            className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
          />
        </div>

        <div>
          <label className="block text-sm text-gray-400 mb-2">Notes</label>
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={4}
            placeholder="Analysis notes, findings, recommended actions..."
            className="w-full px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200"
          />
        </div>

        {currentStatus && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-gray-500">Current:</span>
            <span className={`px-2 py-0.5 rounded ${statusColors[currentStatus] || 'text-gray-400 bg-gray-500/10'}`}>
              {currentStatus}
            </span>
          </div>
        )}
      </div>

      <div className="flex gap-2 mt-5">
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
          onClick={() => {
            if (mode === 'analyze') onAnalyze(status, analyst, notes)
            else onForward(analyst, notes)
          }}
          disabled={isBusy}
          className="flex-1 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-50"
        >
          {isBusy
            ? (mode === 'analyze' ? 'Saving...' : 'Forwarding...')
            : (mode === 'analyze' ? 'Save Analysis' : 'Forward to Augur')}
        </button>
      </div>
    </Modal>
  )
}