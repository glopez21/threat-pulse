"""
Alert/case lifecycle state machine.

ThreatPulse is the Tier-1 system of record: every alert starts ``new`` and
moves through triage/assignment/resolution, or is escalated to the Augur
tier-2 hub and comes back either ``resolved`` or ``closed_by_augur``.

The transition graph is intentionally strict so analysts (and integrations)
cannot skip stages silently; a few pragmatic edges (``reopen`` from any
terminal state) mirror real SOC behavior.
"""

from __future__ import annotations

from dataclasses import dataclass

# Canonical lifecycle states. "open" is a legacy alias for "new" kept so the
# pre-lifecycle records (created with status='open') remain valid and visible.
NEW = "new"
OPEN = "open"
TRIAGED = "triaged"
ASSIGNED = "assigned"
RESOLVING = "resolving"
RESOLVED = "resolved"
ESCALATED = "escalated"
IN_AUGUR = "in_augur"
CLOSED_BY_AUGUR = "closed_by_augur"
REOPENED = "reopened"
DEFERRED = "deferred"

# States that mean "still being worked": dedup only collapses into these.
ACTIVE_STATUSES: frozenset[str] = frozenset(
    {NEW, OPEN, TRIAGED, ASSIGNED, RESOLVING, ESCALATED, IN_AUGUR, REOPENED, DEFERRED}
)

TERMINAL_STATUSES: frozenset[str] = frozenset({RESOLVED, CLOSED_BY_AUGUR})

# Valid transitions: source -> allowed destinations.
TRANSITIONS: dict[str, frozenset[str]] = {
    NEW: frozenset({TRIAGED, RESOLVING, RESOLVED, ESCALATED, REOPENED, DEFERRED}),
    OPEN: frozenset({TRIAGED, RESOLVING, RESOLVED, ESCALATED, REOPENED, DEFERRED}),
    TRIAGED: frozenset({ASSIGNED, RESOLVING, RESOLVED, ESCALATED, REOPENED, NEW, DEFERRED}),
    ASSIGNED: frozenset({RESOLVING, RESOLVED, ESCALATED, TRIAGED, DEFERRED}),
    RESOLVING: frozenset({RESOLVED, ESCALATED, TRIAGED, DEFERRED}),
    RESOLVED: frozenset({REOPENED}),
    ESCALATED: frozenset({IN_AUGUR, RESOLVING, RESOLVED}),
    IN_AUGUR: frozenset({CLOSED_BY_AUGUR, RESOLVED, REOPENED, RESOLVING}),
    CLOSED_BY_AUGUR: frozenset({REOPENED, RESOLVED}),
    REOPENED: frozenset({TRIAGED, RESOLVING, RESOLVED, ESCALATED, DEFERRED}),
    DEFERRED: frozenset({TRIAGED, RESOLVING, RESOLVED, ESCALATED, REOPENED}),
}


def canonicalize(status: str | None) -> str:
    """Map a stored status to its canonical lifecycle form (open == new)."""
    if not status:
        return OPEN
    s = status.lower().strip()
    if s == OPEN:
        return NEW
    return s


@dataclass(frozen=True)
class TransitionError(ValueError):
    current: str
    target: str
    message: str


def can_transition(current: str | None, target: str) -> bool:
    src = canonicalize(current)
    tgt = target.lower().strip()
    if tgt == OPEN:
        tgt = NEW
    return tgt in TRANSITIONS.get(src, frozenset())


def validate_transition(current: str | None, target: str) -> str:
    """
    Return the canonical target state if the transition is legal.

    Raises TransitionError otherwise.
    """
    tgt = target.lower().strip()
    if tgt == OPEN:
        tgt = NEW
    if tgt == NEW and canonicalize(current) == OPEN:
        # no-op, keep the stored value stable
        return current or OPEN
    if not can_transition(current, tgt):
        src = canonicalize(current)
        raise TransitionError(
            current=src,
            target=tgt,
            message=f"Invalid alert transition: {src} -> {tgt}",
        )
    return tgt


# Diagnostic / UI helper: which actions are reachable right now.
def available_transitions(current: str | None) -> list[str]:
    src = canonicalize(current)
    return sorted(TRANSITIONS.get(src, frozenset()))
