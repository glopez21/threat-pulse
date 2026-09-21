/**
 * Shared triage constants for the alerting console.
 *
 * Escalation tiers an L1 analyst can defer up to (not another L1 — the
 * deferrer IS L1). Recorded as ``deferred_to`` metadata on the alert.
 */
export const DEFER_TARGETS = [
  { value: 'l2', label: 'L2 SOC' },
  { value: 'supervision', label: 'Supervision' },
  { value: 'engineer', label: 'Engineer' },
]

export function deferLabel(value?: string): string {
  return DEFER_TARGETS.find((t) => t.value === value)?.label ?? value ?? ''
}