import { useEffect, useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { FiActivity, FiGitBranch, FiZap, FiClock, FiRefreshCw, FiShield, FiArrowRight } from 'react-icons/fi'
import { automationApi } from '../lib/api'

type Workflow = {
  name: string
  description?: string
  schedule?: { interval_seconds?: number; interval_minutes?: number }
  defaults?: Record<string, unknown>
  steps?: Array<Record<string, unknown>>
}

type ActionRecord = {
  action: string
  timestamp?: string
  source?: string
  [key: string]: unknown
}

const ACTION_FIELDS: Record<string, { label: string; name: string; placeholder?: string }[]> = {
  block_ip: [
    { name: 'ip', label: 'IP Address', placeholder: '10.10.10.10' },
    { name: 'reason', label: 'Reason', placeholder: 'Firewall block reason' },
  ],
  quarantine_host: [
    { name: 'host', label: 'Hostname', placeholder: 'endpoint-01' },
    { name: 'reason', label: 'Reason', placeholder: 'EDR quarantine' },
  ],
  disable_user: [
    { name: 'user', label: 'Username', placeholder: 'jsmith' },
    { name: 'reason', label: 'Reason', placeholder: 'Suspicious activity' },
  ],
  notify: [
    { name: 'channel', label: 'Channel', placeholder: 'alerts' },
    { name: 'message', label: 'Message', placeholder: 'Automation notification' },
  ],
  soar_webhook: [
    { name: 'url', label: 'Webhook URL', placeholder: 'https://soar.local/webhook' },
    { name: 'payload', label: 'Payload (JSON)', placeholder: '{"indicator":"1.1.1.1"}' },
  ],
}

const actionOptions = Object.keys(ACTION_FIELDS)

const ACTION_LABELS: Record<string, string> = {
  block_ip: 'Block IP',
  quarantine_host: 'Quarantine Host',
  disable_user: 'Disable User',
  notify: 'Notify',
  soar_webhook: 'SOAR/Webhook',
}

function ago(ts: string): string {
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000)
  if (s < 60) return `${Math.round(s)}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}

function stepSummary(step: Record<string, unknown>): { action: string; params: string[] } {
  const action = String(step.action ?? '')
  const params = Object.entries(step)
    .filter(([k]) => k !== 'action')
    .map(([k, v]) => {
      const str = typeof v === 'object' ? JSON.stringify(v) : String(v)
      return `${k}: ${str}`
    })
  return { action, params }
}

function actionSummary(item: ActionRecord): { target: string; detail: string } {
  const target = String(
    item.ip ?? item.host ?? item.url ?? item.user ?? item.channel ?? item.name ?? '',
  )
  const detail = String(item.reason ?? item.message ?? '')
  if (item.action === 'soar_webhook') {
    const payload = item.payload as Record<string, unknown> | undefined
    const inner = payload?.target ?? payload?.name ?? ''
    return { target: target || String(inner), detail: detail || 'Escalated to SOAR pipeline' }
  }
  return { target, detail }
}

const PIPELINE_STEPS = [
  'Detect (UEBA rules / correlation / vuln)',
  'Alert published → Redis → alerting service',
  'Alert persisted (Alerts page)',
  '_trigger_automation → block/respond workflow',
  'Workflow executes steps (block_ip, notify…)',
  'soar_webhook → n8n Augur webhook (e.g. augur-block-ip)',
]

export default function Automation() {
  const [workflows, setWorkflows] = useState<Workflow[]>([])
  const [history, setHistory] = useState<ActionRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [selectedWorkflow, setSelectedWorkflow] = useState('')
  const [contextInput, setContextInput] = useState('{}')
  const [actionType, setActionType] = useState('block_ip')
  const [actionForm, setActionForm] = useState<Record<string, string>>({})
  const [runningWorkflow, setRunningWorkflow] = useState(false)
  const [submittingAction, setSubmittingAction] = useState(false)
  const [newWorkflow, setNewWorkflow] = useState({
    name: '',
    description: '',
    intervalMinutes: '',
    action: 'block_ip',
    actionConfig: '{"ip":"127.0.0.1"}',
  })

  useEffect(() => {
    refreshAll()
  }, [])

  const refreshAll = async () => {
    try {
      setLoading(true)
      const [workflowRes, historyRes] = await Promise.all([
        automationApi.get('/workflows'),
        automationApi.get('/actions'),
      ])
      setWorkflows(workflowRes.data)
      setHistory(historyRes.data)
      if (!selectedWorkflow && workflowRes.data.length) {
        setSelectedWorkflow(workflowRes.data[0].name)
      }
    } catch (error) {
      console.error(error)
      toast.error('Failed to load automation data')
    } finally {
      setLoading(false)
    }
  }

  const workflowSchedule = useMemo(() => {
    const wf = workflows.find((w) => w.name === selectedWorkflow)
    if (!wf) return ''
    const schedule = wf.schedule
    if (!schedule) return 'Manual'
    if (schedule.interval_seconds) return `Every ${schedule.interval_seconds}s`
    if (schedule.interval_minutes) return `Every ${schedule.interval_minutes}m`
    return 'Manual'
  }, [workflows, selectedWorkflow])

  const handleActionChange = (field: string, value: string) => {
    setActionForm((prev) => ({ ...prev, [field]: value }))
  }

  const submitAction = async () => {
    const fields = ACTION_FIELDS[actionType]
    for (const field of fields) {
      if (!actionForm[field.name]) {
        toast.error(`Field ${field.label} is required`)
        return
      }
    }

    const payloadData: Record<string, unknown> = {}
    for (const field of fields) {
      if (field.name === 'payload') {
        try {
          payloadData[field.name] = JSON.parse(actionForm[field.name])
        } catch {
          toast.error('Payload must be valid JSON')
          return
        }
      } else {
        payloadData[field.name] = actionForm[field.name]
      }
    }

    setSubmittingAction(true)
    try {
      await automationApi.post('/actions', {
        action: actionType,
        data: payloadData,
      })
      toast.success('Action queued')
      setActionForm({})
      refreshHistory()
    } catch (error) {
      console.error(error)
      toast.error('Action failed')
    } finally {
      setSubmittingAction(false)
    }
  }

  const refreshHistory = async () => {
    try {
      const { data } = await automationApi.get('/actions')
      setHistory(data)
    } catch (error) {
      console.error(error)
      toast.error('Could not refresh history')
    }
  }

  const runWorkflow = async () => {
    if (!selectedWorkflow) {
      toast.error('Select a workflow first')
      return
    }

    let context: Record<string, unknown> = {}
    try {
      context = JSON.parse(contextInput || '{}')
    } catch {
      toast.error('Context must be valid JSON')
      return
    }

    setRunningWorkflow(true)
    try {
      await automationApi.post('/workflows/run', {
        name: selectedWorkflow,
        context,
      })
      toast.success('Workflow executed')
      refreshHistory()
    } catch (error) {
      console.error(error)
      toast.error('Workflow failed')
    } finally {
      setRunningWorkflow(false)
    }
  }

  const createWorkflow = async () => {
    if (!newWorkflow.name.trim()) {
      toast.error('Workflow name is required')
      return
    }
    let actionPayload: Record<string, unknown> = {}
    try {
      actionPayload = JSON.parse(newWorkflow.actionConfig || '{}')
    } catch {
      toast.error('Action payload must be valid JSON')
      return
    }

    const schedule = newWorkflow.intervalMinutes
      ? { interval_minutes: Number(newWorkflow.intervalMinutes) }
      : undefined

    try {
      await automationApi.post('/workflows', {
        name: newWorkflow.name,
        description: newWorkflow.description,
        schedule,
        steps: [
          {
            action: newWorkflow.action,
            ...actionPayload,
          },
        ],
      })
      toast.success('Workflow saved')
      setNewWorkflow({
        name: '',
        description: '',
        intervalMinutes: '',
        action: 'block_ip',
        actionConfig: '{"ip":"127.0.0.1"}',
      })
      refreshAll()
    } catch (error) {
      console.error(error)
      toast.error('Could not save workflow')
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">Automation &amp; Playbooks</h1>
        <button
          onClick={refreshAll}
          className="flex items-center gap-2 px-3 py-1.5 text-sm border border-cyber-primary/40 rounded hover:bg-cyber-primary/10"
        >
          <FiRefreshCw />
          Refresh
        </button>
      </div>

      {/* Response pipeline explainer */}
      <div className="bg-cyber-darker border border-cyber-primary/20 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-gray-200 flex items-center gap-2 mb-3">
          <FiGitBranch className="text-cyber-primary" />
          How detection turns into action
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          {PIPELINE_STEPS.map((step, i) => (
            <div key={i} className="flex items-center gap-2">
              <span className="text-xs px-3 py-1.5 rounded-lg bg-cyber-dark border border-cyber-primary/20 text-gray-300">
                {step}
              </span>
              {i < PIPELINE_STEPS.length - 1 && <FiArrowRight className="text-gray-600" />}
            </div>
          ))}
        </div>
      </div>

      <div className="grid gap-6 grid-cols-1 xl:grid-cols-3">
        {/* Workflow definitions */}
        <section className="col-span-2 bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-xl font-semibold text-white">Workflow Definitions</h2>
              <p className="text-sm text-gray-400">What each workflow does, and its steps</p>
            </div>
          </div>

          {loading ? (
            <p className="text-gray-400">Loading workflows...</p>
          ) : workflows.length === 0 ? (
            <p className="text-gray-500">No workflows defined.</p>
          ) : (
            <div className="space-y-3">
              {workflows.map((workflow) => {
                const schedule =
                  workflow.schedule?.interval_minutes
                    ? `Every ${workflow.schedule.interval_minutes}m`
                    : workflow.schedule?.interval_seconds
                      ? `Every ${workflow.schedule.interval_seconds}s`
                      : 'Manual'
                return (
                  <div
                    key={workflow.name}
                    className={`border rounded-lg p-4 transition-colors ${
                      selectedWorkflow === workflow.name
                        ? 'border-cyber-primary bg-cyber-primary/5'
                        : 'border-cyber-primary/15 bg-cyber-dark/60 hover:border-cyber-primary/40'
                    }`}
                  >
                    <button
                      className="w-full text-left"
                      onClick={() => setSelectedWorkflow(workflow.name)}
                    >
                      <div className="flex items-center justify-between flex-wrap gap-2">
                        <span className="font-semibold text-white flex items-center gap-2">
                          <FiZap className="text-cyber-primary" />
                          {workflow.name}
                        </span>
                        <span className="text-xs px-2 py-0.5 rounded bg-cyber-dark text-gray-400">
                          {schedule}
                        </span>
                      </div>
                      {workflow.description && (
                        <p className="text-sm text-gray-400 mt-1">{workflow.description}</p>
                      )}
                      <ol className="mt-3 space-y-1.5">
                        {(workflow.steps ?? []).map((step, i) => {
                          const { action, params } = stepSummary(step)
                          return (
                            <li key={i} className="flex items-start gap-2 text-sm">
                              <span className="mt-0.5 shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-cyber-primary/15 text-cyber-primary font-semibold w-5 text-center">
                                {i + 1}
                              </span>
                              <span className="text-cyan-300 font-medium shrink-0">
                                {ACTION_LABELS[action] ?? action}
                              </span>
                              <span className="text-xs text-gray-400">{params.join(' · ')}</span>
                            </li>
                          )
                        })}
                      </ol>
                    </button>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* Run a workflow */}
        <section className="bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="text-xl font-semibold text-white">Run a Workflow</h2>
            <p className="text-sm text-gray-400">Trigger a playbook manually with a context payload</p>
          </div>

          <label className="text-gray-400 text-sm">Workflow</label>
          <select
            value={selectedWorkflow}
            onChange={(e) => setSelectedWorkflow(e.target.value)}
            className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
          >
            {workflows.map((workflow) => (
              <option key={workflow.name} value={workflow.name}>
                {workflow.name}
              </option>
            ))}
          </select>
          <p className="text-xs text-gray-500 mt-1">Schedule: {workflowSchedule}</p>

          <label className="text-gray-400 text-sm block mt-4">Context (JSON)</label>
          <textarea
            value={contextInput}
            onChange={(e) => setContextInput(e.target.value)}
            rows={4}
            className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white font-mono text-xs"
            placeholder='{"ip":"10.10.10.10","reason":"manual test"}'
          />

          <div className="mt-4 flex gap-3">
            <button
              onClick={runWorkflow}
              disabled={runningWorkflow}
              className="flex-1 bg-cyber-primary/80 hover:bg-cyber-primary text-black px-4 py-2 rounded shadow disabled:opacity-50"
            >
              {runningWorkflow ? 'Running...' : 'Run Workflow'}
            </button>
            <button
              onClick={async () => {
                try {
                  await automationApi.post('/workflows/reload')
                  toast.success('Workflows reloaded')
                  refreshAll()
                } catch {
                  toast.error('Reload failed')
                }
              }}
              className="px-4 py-2 border border-cyber-primary/40 rounded text-gray-300 hover:bg-cyber-primary/10"
            >
              Reload
            </button>
          </div>
        </section>

        {/* Recent executions */}
        <section className="xl:col-span-2 bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-xl font-semibold text-white flex items-center gap-2">
                <FiActivity className="text-cyber-primary" />
                Recent Executions
              </h2>
              <p className="text-sm text-gray-400">Actions actually executed on this platform</p>
            </div>
            <button onClick={refreshHistory} className="text-xs text-cyber-primary">
              Refresh
            </button>
          </div>

          {history.length === 0 ? (
            <p className="text-gray-500">No actions recorded yet.</p>
          ) : (
            <div className="grid gap-2 md:grid-cols-2">
              {history.map((item, index) => {
                const { target, detail } = actionSummary(item)
                return (
                  <div
                    key={index}
                    className="border border-cyber-primary/10 rounded-lg px-3 py-2.5 bg-cyber-dark/60"
                  >
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="flex items-center gap-2 text-sm">
                        <FiZap className="text-cyber-primary shrink-0" />
                        <span className="font-semibold text-cyan-300">
                          {ACTION_LABELS[item.action] ?? item.action}
                        </span>
                        {target && (
                          <span className="font-mono text-gray-200 text-xs">{target}</span>
                        )}
                      </span>
                      {item.timestamp && (
                        <span className="text-xs text-gray-500 flex items-center gap-1">
                          <FiClock />
                          {ago(String(item.timestamp))}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-1 flex-wrap">
                      <span className="text-xs text-gray-500 truncate">
                        {detail ? detail : item.source ? `triggered by ${item.source}` : ''}
                      </span>
                    </div>
                    <details className="mt-2">
                      <summary className="text-xs text-gray-500 cursor-pointer hover:text-gray-300">
                        Full payload
                      </summary>
                      <pre className="text-[11px] text-gray-400 overflow-auto mt-1">
                        {JSON.stringify(item, null, 2)}
                      </pre>
                    </details>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* On-demand actions */}
        <section className="bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="text-xl font-semibold text-white">On-demand Actions</h2>
            <p className="text-sm text-gray-400">Trigger response actions instantly</p>
          </div>

          <label className="text-gray-400 text-sm">Action</label>
          <select
            value={actionType}
            onChange={(e) => {
              setActionType(e.target.value)
              setActionForm({})
            }}
            className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
          >
            {actionOptions.map((option) => (
              <option key={option} value={option}>
                {ACTION_LABELS[option] ?? option}
              </option>
            ))}
          </select>

          <div className="mt-4 space-y-3">
            {ACTION_FIELDS[actionType].map((field) => (
              <div key={field.name}>
                <label className="text-gray-400 text-sm">{field.label}</label>
                {field.name === 'payload' ? (
                  <textarea
                    rows={3}
                    value={actionForm[field.name] || ''}
                    placeholder={field.placeholder}
                    onChange={(e) => handleActionChange(field.name, e.target.value)}
                    className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white font-mono text-xs"
                  />
                ) : (
                  <input
                    type="text"
                    value={actionForm[field.name] || ''}
                    placeholder={field.placeholder}
                    onChange={(e) => handleActionChange(field.name, e.target.value)}
                    className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
                  />
                )}
              </div>
            ))}
          </div>

          <button
            onClick={submitAction}
            disabled={submittingAction}
            className="mt-4 w-full bg-cyber-primary/80 hover:bg-cyber-primary text-black px-4 py-2 rounded shadow disabled:opacity-50 flex items-center justify-center gap-2"
          >
            <FiShield />
            {submittingAction ? 'Executing...' : 'Execute Action'}
          </button>
        </section>

        {/* Workflow builder */}
        <section className="col-span-full bg-cyber-darker border border-cyber-primary/30 rounded-xl p-6">
          <h2 className="text-xl font-semibold text-white mb-2">Workflow Builder</h2>
          <p className="text-sm text-gray-400 mb-4">Create lightweight response workflows directly from the UI.</p>
          <div className="grid gap-4 md:grid-cols-4">
            <div>
              <label className="text-gray-400 text-sm">Name</label>
              <input
                type="text"
                value={newWorkflow.name}
                onChange={(e) => setNewWorkflow((prev) => ({ ...prev, name: e.target.value }))}
                className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
              />
            </div>
            <div>
              <label className="text-gray-400 text-sm">Description</label>
              <input
                type="text"
                value={newWorkflow.description}
                onChange={(e) => setNewWorkflow((prev) => ({ ...prev, description: e.target.value }))}
                className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
              />
            </div>
            <div>
              <label className="text-gray-400 text-sm">Interval (minutes)</label>
              <input
                type="number"
                min="0"
                value={newWorkflow.intervalMinutes}
                onChange={(e) => setNewWorkflow((prev) => ({ ...prev, intervalMinutes: e.target.value }))}
                className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
              />
              <p className="text-xs text-gray-500">Leave blank for manual only</p>
            </div>
            <div>
              <label className="text-gray-400 text-sm">Action</label>
              <select
                value={newWorkflow.action}
                onChange={(e) => setNewWorkflow((prev) => ({ ...prev, action: e.target.value }))}
                className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
              >
                {actionOptions.map((option) => (
                  <option key={option} value={option}>
                    {ACTION_LABELS[option] ?? option}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="mt-4">
            <label className="text-gray-400 text-sm">Action Payload (JSON)</label>
            <textarea
              rows={3}
              value={newWorkflow.actionConfig}
              onChange={(e) => setNewWorkflow((prev) => ({ ...prev, actionConfig: e.target.value }))}
              className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white font-mono text-xs"
            />
          </div>
          <div className="mt-4 flex gap-3">
            <button
              onClick={createWorkflow}
              className="bg-cyber-primary/80 hover:bg-cyber-primary text-black px-4 py-2 rounded shadow"
            >
              Save Workflow
            </button>
            <button
              onClick={() =>
                setNewWorkflow({
                  name: '',
                  description: '',
                  intervalMinutes: '',
                  action: 'block_ip',
                  actionConfig: '{"ip":"127.0.0.1"}',
                })
              }
              className="px-4 py-2 border border-cyber-primary/40 rounded text-gray-300 hover:bg-cyber-primary/10"
            >
              Reset
            </button>
          </div>
        </section>
      </div>
    </div>
  )
}