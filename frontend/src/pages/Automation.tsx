import { useEffect, useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { automationApi } from '../lib/api'

type Workflow = {
  name: string
  description?: string
  schedule?: { interval_seconds?: number; interval_minutes?: number }
  defaults?: Record<string, unknown>
  steps?: Array<Record<string, unknown>>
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

export default function Automation() {
  const [workflows, setWorkflows] = useState<Workflow[]>([])
  const [history, setHistory] = useState<Record<string, unknown>[]>([])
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
    if (schedule.interval_seconds) {
      return `Every ${schedule.interval_seconds}s`
    }
    if (schedule.interval_minutes) {
      return `Every ${schedule.interval_minutes}m`
    }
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
    fields.forEach((field) => {
      if (field.name === 'payload') {
        try {
          payloadData[field.name] = JSON.parse(actionForm[field.name])
        } catch (error) {
          toast.error('Payload must be valid JSON')
          return
        }
      } else {
        payloadData[field.name] = actionForm[field.name]
      }
    })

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
    } catch (error) {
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
    } catch (error) {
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
    <div className="grid gap-6 grid-cols-1 xl:grid-cols-3">
      <section className="col-span-2 bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6 shadow-xl shadow-cyber-primary/5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-xl font-semibold text-white">Workflow Orchestration</h2>
            <p className="text-sm text-gray-400">Schedule and run automated response playbooks</p>
          </div>
          <button
            onClick={refreshAll}
            className="px-3 py-1 text-sm border border-cyber-primary/40 rounded hover:bg-cyber-primary/10"
          >
            Refresh
          </button>
        </div>

        {loading ? (
          <p className="text-gray-400">Loading workflows...</p>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            <div>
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
            </div>
            <div>
              <label className="text-gray-400 text-sm">Context (JSON)</label>
              <textarea
                value={contextInput}
                onChange={(e) => setContextInput(e.target.value)}
                rows={4}
                className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
              />
            </div>
          </div>
        )}

        <div className="mt-4 flex gap-3">
          <button
            onClick={runWorkflow}
            disabled={runningWorkflow}
            className="bg-cyber-primary/80 hover:bg-cyber-primary text-black px-4 py-2 rounded shadow disabled:opacity-50"
          >
            {runningWorkflow ? 'Running...' : 'Run Workflow'}
          </button>
          <button
            onClick={async () => {
              try {
                await automationApi.post('/workflows/reload')
                toast.success('Workflows reloaded')
                refreshAll()
              } catch (error) {
                toast.error('Reload failed')
              }
            }}
            className="px-4 py-2 border border-cyber-primary/40 rounded text-gray-300 hover:bg-cyber-primary/10"
          >
            Reload Definitions
          </button>
        </div>

        {selectedWorkflow && (
          <div className="mt-6 bg-cyber-dark/70 border border-cyber-primary/10 rounded-lg p-4">
            <h3 className="text-lg mb-2 text-white">Workflow Steps</h3>
            <div className="space-y-2 text-sm text-gray-300">
              {workflows
                .find((w) => w.name === selectedWorkflow)
                ?.steps?.map((step, index) => (
                  <div key={index} className="border border-cyber-primary/10 rounded p-2">
                    <div className="text-cyber-primary font-semibold">{index + 1}. {String(step.action ?? '')}</div>
                    <pre className="text-xs text-gray-400 mt-1 overflow-auto">{JSON.stringify(step, null, 2)}</pre>
                  </div>
                )) || <p className="text-gray-500">No steps defined</p>}
            </div>
          </div>
        )}
      </section>

      <section className="bg-cyber-darker border border-cyber-primary/20 rounded-xl p-6 shadow-xl shadow-cyber-primary/5">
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
            <option key={option} value={option}>{option}</option>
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
                  className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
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
          className="mt-4 w-full bg-cyber-primary/80 hover:bg-cyber-primary text-black px-4 py-2 rounded shadow disabled:opacity-50"
        >
          {submittingAction ? 'Executing...' : 'Execute Action'}
        </button>

        <div className="mt-6">
          <div className="flex items-center justify-between">
            <h3 className="text-white font-semibold">Recent Activity</h3>
            <button onClick={refreshHistory} className="text-xs text-cyber-primary">Refresh</button>
          </div>
          <div className="mt-3 space-y-2 max-h-60 overflow-auto text-sm">
            {history.length === 0 && <p className="text-gray-500">No actions recorded</p>}
            {history.map((item, index) => (
              <div key={index} className="border border-cyber-primary/10 rounded px-3 py-2 bg-cyber-dark/60">
                <div className="flex justify-between text-gray-300">
                  <span className="font-semibold text-cyber-primary">{String(item.action ?? '')}</span>
                  <span className="text-xs text-gray-500">{String(item.timestamp ?? '')}</span>
                </div>
                <pre className="text-xs text-gray-400 overflow-auto mt-1">{JSON.stringify(item, null, 2)}</pre>
              </div>
            ))}
          </div>
        </div>
      </section>
      <section className="col-span-3 bg-cyber-darker border border-cyber-primary/30 rounded-xl p-6 shadow-xl shadow-cyber-primary/5">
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
                <option key={option} value={option}>{option}</option>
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
            className="w-full mt-1 bg-cyber-dark border border-cyber-primary/30 rounded px-3 py-2 text-white"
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
            onClick={() => setNewWorkflow({
              name: '',
              description: '',
              intervalMinutes: '',
              action: 'block_ip',
              actionConfig: '{"ip":"127.0.0.1"}',
            })}
            className="px-4 py-2 border border-cyber-primary/40 rounded text-gray-300 hover:bg-cyber-primary/10"
          >
            Reset
          </button>
        </div>
      </section>
    </div>
  )
}
