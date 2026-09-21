/**
 * SOC Reports page
 *
 * Lists stored reporting-layer artifacts (per-alert reports + daily digests)
 * from the alerting service (docs/REPORTING.md) and drives the review
 * workflow: draft -> ready_for_review -> reviewed, plus download.
 */

import { useMemo, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiFileText,
  FiCalendar,
  FiDownload,
  FiEye,
  FiCheck,
  FiX,
  FiRefreshCw,
  FiCheckCircle,
  FiClock,
  FiAlertTriangle,
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { alertingApi } from '../lib/api'
import { useAuthStore } from '../stores/auth'
import { handleApiError } from '../types/api'
import MarkdownView from '../components/MarkdownView'
import type { AlertReport, ReportStatus } from '../types/api'

type CategoryTab = 'all' | 'daily' | 'per_alert'
type StatusFilter = 'all' | ReportStatus

const statusMeta: Record<ReportStatus, { label: string; color: string }> = {
  draft: { label: 'Draft', color: 'bg-amber-500/10 text-amber-400 border-amber-500/30' },
  ready_for_review: { label: 'Ready for review', color: 'bg-cyan-500/10 text-cyber-secondary border-cyber-secondary/30' },
  reviewed: { label: 'Reviewed', color: 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/30' },
}

function reportTitle(r: AlertReport): string {
  return r.report_type === 'daily'
    ? `SOC Daily — ${r.report_date ?? '-'}`
    : `Alert #${r.entity_id ?? '?'}`
}

function fmt(ts?: string | null): string {
  if (!ts) return '-'
  const d = new Date(ts)
  return Number.isNaN(d.getTime())
    ? ts
    : d.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
}

function todayISO(): string {
  const d = new Date()
  const off = d.getTimezoneOffset()
  const local = new Date(d.getTime() - off * 60000)
  return local.toISOString().slice(0, 10)
}

export default function Reports() {
  const { user } = useAuthStore()
  const queryClient = useQueryClient()
  const [categoryTab, setCategoryTab] = useState<CategoryTab>('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [viewing, setViewing] = useState<AlertReport | null>(null)
  const [reviewing, setReviewing] = useState<AlertReport | null>(null)
  const [reviewer, setReviewer] = useState(user?.username || 'soc-chief')
  const [reviewNotes, setReviewNotes] = useState('')

  /** Load all stored reports (small cardinality; filtered client-side). */
  const { data: reports, isLoading, isError, refetch, isRefetching } = useQuery<AlertReport[]>({
    queryKey: ['reports'],
    queryFn: async () => {
      const res = await alertingApi.get('/api/v1/reports', { params: { limit: 200 } })
      return res.data ?? []
    },
  })

  const sorted = useMemo(() => {
    const list = [...(reports ?? [])]
    list.sort((a, b) => (b.generated_at ?? '').localeCompare(a.generated_at ?? ''))
    return list
  }, [reports])

  const filtered = useMemo(
    () =>
      sorted.filter(
        (r) =>
          (categoryTab === 'all' || r.report_type === categoryTab) &&
          (statusFilter === 'all' || r.status === statusFilter),
      ),
    [sorted, categoryTab, statusFilter],
  )

  const stats = useMemo(() => {
    const all = sorted
    return {
      total: all.length,
      drafts: all.filter((r) => r.status === 'draft').length,
      ready: all.filter((r) => r.status === 'ready_for_review').length,
      reviewed: all.filter((r) => r.status === 'reviewed').length,
    }
  }, [sorted])

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ['reports'] })

  /** Generate today's daily digest (GET generates + persists, returns row). */
  const generateDaily = useMutation({
    mutationFn: async () => {
      const res = await alertingApi.get('/api/v1/reports/daily', {
        params: { date: todayISO() },
      })
      return res.data as AlertReport
    },
    onSuccess: (report) => {
      toast.success('Daily digest generated')
      invalidate()
      setViewing(report)
    },
    onError: (error) => handleApiError(error),
  })

  /** Hand a digest off to the supervisor queue. */
  const markReady = useMutation({
    mutationFn: async (id: number) => {
      const res = await alertingApi.post(`/api/v1/reports/daily/${id}/ready`)
      return res.data as AlertReport
    },
    onSuccess: () => {
      toast.success('Report is ready for review')
      invalidate()
    },
    onError: (error) => handleApiError(error),
  })

  /** Mark reviewed by the SOC chief / senior engineer. */
  const reviewReport = useMutation({
    mutationFn: async ({
      id,
      payload,
    }: {
      id: number
      payload: { reviewer: string; review_notes?: string | null }
    }) => {
      const res = await alertingApi.post(`/api/v1/reports/${id}/review`, payload)
      return res.data as AlertReport
    },
    onSuccess: () => {
      toast.success('Report reviewed')
      setReviewing(null)
      invalidate()
    },
    onError: (error) => handleApiError(error),
  })

  /** Download raw markdown as an attachment (auth header via alertingApi). */
  const download = async (r: AlertReport) => {
    try {
      const res = await alertingApi.get(`/api/v1/reports/${r.id}/download`, {
        responseType: 'blob',
      })
      const url = URL.createObjectURL(res.data as Blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `report-${r.id}.md`
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      URL.revokeObjectURL(url)
    } catch (error) {
      handleApiError(error)
    }
  }

  const submitReview = () => {
    if (!reviewing) return
    if (!reviewer.trim()) {
      toast.error('Enter a reviewer')
      return
    }
    reviewReport.mutate({
      id: reviewing.id,
      payload: {
        reviewer: reviewer.trim(),
        ...(reviewNotes.trim() ? { review_notes: reviewNotes.trim() } : {}),
      },
    })
  }

  const tabButton = (tab: CategoryTab, label: string, Icon: typeof FiFileText) => (
    <button
      onClick={() => setCategoryTab(tab)}
      className={`flex items-center gap-2 px-4 py-2.5 border-b-2 text-sm transition-colors ${
        categoryTab === tab
          ? 'border-cyber-primary text-cyber-primary'
          : 'border-transparent text-gray-400 hover:text-gray-200'
      }`}
    >
      <Icon />
      {label}
    </button>
  )

  const chip = (s: StatusFilter, label: string) => (
    <button
      onClick={() => setStatusFilter(s)}
      className={`px-3 py-1 rounded-full text-xs border transition-colors ${
        statusFilter === s
          ? 'bg-cyber-primary/10 text-cyber-primary border-cyber-primary/40'
          : 'border-cyber-primary/20 text-gray-400 hover:border-cyber-primary/40'
      }`}
    >
      {label}
    </button>
  )

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Reports</h1>
          <p className="text-gray-400 text-sm mt-1">
            Per-alert write-ups and daily digests, with a supervisor review queue
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => refetch()}
            disabled={isRefetching}
            className="flex items-center gap-2 px-3 py-2 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-300 hover:border-cyber-primary/40 transition-colors disabled:opacity-50"
          >
            <FiRefreshCw className={isRefetching ? 'animate-spin' : ''} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => generateDaily.mutate()}
            disabled={generateDaily.isPending}
            className="flex items-center gap-2 px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 transition-colors disabled:opacity-50"
          >
            <FiCalendar />
            <span>{generateDaily.isPending ? 'Generating...' : 'Generate Daily Digest'}</span>
          </button>
        </div>
      </div>

      {/* Quick stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 flex items-center gap-3">
          <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
            <FiFileText className="text-cyber-primary" />
          </div>
          <div>
            <p className="text-2xl font-bold text-gray-100">{stats.total}</p>
            <p className="text-gray-400 text-sm">Reports Stored</p>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 flex items-center gap-3">
          <div className="w-10 h-10 rounded-full bg-amber-500/20 flex items-center justify-center">
            <FiClock className="text-amber-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-gray-100">{stats.drafts}</p>
            <p className="text-gray-400 text-sm">Drafts</p>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-secondary/20 flex items-center gap-3">
          <div className="w-10 h-10 rounded-full bg-cyber-secondary/20 flex items-center justify-center">
            <FiCheckCircle className="text-cyber-secondary" />
          </div>
          <div>
            <p className="text-2xl font-bold text-gray-100">{stats.ready}</p>
            <p className="text-gray-400 text-sm">Ready for Review</p>
          </div>
        </div>
        <div className="bg-cyber-darker rounded-lg p-4 border border-cyber-primary/10 flex items-center gap-3">
          <div className="w-10 h-10 rounded-full bg-cyber-primary/20 flex items-center justify-center">
            <FiCheck className="text-cyber-primary" />
          </div>
          <div>
            <p className="text-2xl font-bold text-gray-100">{stats.reviewed}</p>
            <p className="text-gray-400 text-sm">Reviewed</p>
          </div>
        </div>
      </div>

      {/* Tabs + status filter */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cyber-primary/20">
        <div className="flex">
          {tabButton('all', 'All', FiFileText)}
          {tabButton('daily', 'Daily Digests', FiCalendar)}
          {tabButton('per_alert', 'Per-Alert', FiAlertTriangle)}
        </div>
        <div className="flex gap-2 pb-2">
          {chip('all', 'All')}
          {chip('draft', 'Drafts')}
          {chip('ready_for_review', 'Queue')}
          {chip('reviewed', 'Reviewed')}
        </div>
      </div>

      {/* Reports table */}
      <div className="bg-cyber-darker rounded-lg border border-cyber-primary/10 overflow-hidden">
        {isLoading ? (
          <div className="text-center py-10 text-gray-500">Loading reports...</div>
        ) : isError ? (
          <div className="text-center py-10 text-cyber-danger">
            Failed to load reports. Is the alerting service unreachable?
          </div>
        ) : filtered.length === 0 ? (
          <div className="text-center py-10 text-gray-500">
            No reports yet. Generate a daily digest or create one from an alert.
          </div>
        ) : (
          <table className="w-full">
            <thead>
              <tr className="border-b border-cyber-primary/10">
                <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Report</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Type</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Status</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Generated</th>
                <th className="px-4 py-3 text-left text-gray-400 font-medium text-sm">Reviewer</th>
                <th className="px-4 py-3 text-right text-gray-400 font-medium text-sm">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((r) => {
                const meta = statusMeta[r.status]
                return (
                  <tr key={r.id} className="border-b border-cyber-primary/5 hover:bg-cyber-primary/5">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2 text-gray-200">
                        {r.report_type === 'daily' ? (
                          <FiCalendar className="text-cyber-secondary shrink-0" />
                        ) : (
                          <FiFileText className="text-cyber-primary shrink-0" />
                        )}
                        <span className="truncate max-w-[260px]">{reportTitle(r)}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-xs ${
                          r.report_type === 'daily'
                            ? 'bg-cyber-secondary/10 text-cyber-secondary'
                            : 'bg-cyber-primary/10 text-cyber-primary'
                        }`}
                      >
                        {r.report_type === 'daily' ? 'daily' : 'per-alert'}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`px-2 py-0.5 rounded text-xs border ${meta.color}`}>
                        {meta.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-gray-400 text-sm">{fmt(r.generated_at)}</td>
                    <td className="px-4 py-3 text-gray-400 text-sm">{r.reviewer || '-'}</td>
                    <td className="px-4 py-3">
                      <div className="flex justify-end gap-1">
                        <button
                          onClick={() => setViewing(r)}
                          className="p-1.5 text-gray-400 hover:text-cyber-primary transition-colors"
                          title="View markdown"
                        >
                          <FiEye />
                        </button>
                        {r.report_type === 'daily' && r.status === 'draft' && (
                          <button
                            onClick={() => markReady.mutate(r.id)}
                            disabled={markReady.isPending}
                            className="p-1.5 text-gray-400 hover:text-cyber-secondary transition-colors disabled:opacity-50"
                            title="Ready for review"
                          >
                            <FiCheckCircle />
                          </button>
                        )}
                        {r.status === 'ready_for_review' && (
                          <button
                            onClick={() => {
                              setReviewing(r)
                              setReviewer(r.reviewer || user?.username || 'soc-chief')
                              setReviewNotes(r.review_notes || '')
                            }}
                            className="p-1.5 text-gray-400 hover:text-cyber-primary transition-colors"
                            title="Mark reviewed"
                          >
                            <FiCheck />
                          </button>
                        )}
                        <button
                          onClick={() => download(r)}
                          className="p-1.5 text-gray-400 hover:text-cyber-secondary transition-colors"
                          title="Download markdown"
                        >
                          <FiDownload />
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* View report modal */}
      {viewing && (
        <div
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          onClick={() => setViewing(null)}
        >
          <div
            className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-3xl max-h-[85vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="p-4 border-b border-cyber-primary/10 flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-gray-100">{reportTitle(viewing)}</h2>
                <p className="text-xs text-gray-500">
                  {statusMeta[viewing.status].label} · generated {fmt(viewing.generated_at)}
                </p>
              </div>
              <button onClick={() => setViewing(null)} className="text-gray-400 hover:text-gray-200 p-1">
                <FiX />
              </button>
            </div>
            <div className="flex-1 overflow-auto p-4 text-gray-300">
              <MarkdownView markdown={viewing.markdown} />
            </div>
            <div className="p-4 border-t border-cyber-primary/10 flex items-center justify-between">
              <div className="flex gap-2">
                {viewing.report_type === 'daily' && viewing.status === 'draft' && (
                  <button
                    onClick={() => {
                      markReady.mutate(viewing.id)
                      setViewing(null)
                    }}
                    className="px-3 py-1.5 bg-cyber-dark border border-cyber-secondary/30 text-cyber-secondary rounded-lg hover:bg-cyber-secondary/10 text-sm"
                  >
                    Ready for review
                  </button>
                )}
                {viewing.status === 'ready_for_review' && (
                  <button
                    onClick={() => {
                      setReviewing(viewing)
                      setReviewer(user?.username || 'soc-chief')
                      setReviewNotes('')
                    }}
                    className="px-3 py-1.5 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 text-sm"
                  >
                    Mark reviewed
                  </button>
                )}
              </div>
              <button
                onClick={() => download(viewing)}
                className="flex items-center gap-2 px-3 py-1.5 bg-cyber-dark border border-cyber-primary/20 text-cyber-primary rounded-lg hover:border-cyber-primary/40 text-sm"
              >
                <FiDownload />
                Download .md
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Review modal */}
      {reviewing && (
        <div
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4"
          onClick={() => setReviewing(null)}
        >
          <div
            className="bg-cyber-darker rounded-lg border border-cyber-primary/10 w-full max-w-md p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <h2 className="text-lg font-bold text-gray-100 mb-1">Mark reviewed</h2>
            <p className="text-gray-400 text-sm mb-4">{reportTitle(reviewing)}</p>
            <div className="space-y-4">
              <div>
                <label className="block text-gray-400 text-sm mb-2">Reviewer</label>
                <input
                  value={reviewer}
                  onChange={(e) => setReviewer(e.target.value)}
                  className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary"
                  placeholder="soc-chief"
                />
              </div>
              <div>
                <label className="block text-gray-400 text-sm mb-2">Review notes</label>
                <textarea
                  value={reviewNotes}
                  onChange={(e) => setReviewNotes(e.target.value)}
                  rows={3}
                  className="w-full bg-cyber-dark border border-cyber-primary/20 rounded-lg px-4 py-2 text-gray-300 focus:outline-none focus:border-cyber-primary"
                  placeholder="Findings from the review (optional)"
                />
              </div>
            </div>
            <div className="mt-6 flex justify-end gap-3">
              <button onClick={() => setReviewing(null)} className="px-4 py-2 text-gray-400 hover:text-gray-200">
                Cancel
              </button>
              <button
                onClick={submitReview}
                disabled={reviewReport.isPending}
                className="px-4 py-2 bg-cyber-primary text-cyber-dark rounded-lg hover:bg-cyber-primary/80 disabled:opacity-50"
              >
                {reviewReport.isPending ? 'Saving...' : 'Confirm review'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}