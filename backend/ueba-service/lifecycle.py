"""
UEBA detection lifecycle state machine.

Mirrors the alerting-service lifecycle so analysts get a consistent triage
surface across the platform. UEBA detections start ``open`` and move through
triage/assignment/resolution, or are deferred back to the L1 SOC analyst
queue for later follow-up.

Legacy statuses written before the lifecycle existed are canonicalized on
read: ``acknowledged`` -> triaged, ``investigating`` -> resolving,
``false_positive`` -> resolved.
"""

from dataclasses import dataclass

# Canonical lifecycle states.
OPEN = "open"
TRIAGED = "triaged"
ASSIGNED = "assigned"
RESOLVING = "resolving"
RESOLVED = "resolved"
REOPENED = "reopened"
DEFERRED = "deferred"

# States that are still actively being worked (not terminal).
ACTIVE_STATUSES: frozenset[str] = frozenset(
    {OPEN, TRIAGED, ASSIGNED, RESOLVING, REOPENED, DEFERRED}
)

TERMINAL_STATUSES: frozenset[str] = frozenset({RESOLVED})

# Legacy -> canonical mapping for records created before the lifecycle existed.
LEGACY_MAP: dict[str, str] = {
    "acknowledged": TRIAGED,
    "investigating": RESOLVING,
    "false_positive": RESOLVED,
}

# Valid transitions: source -> allowed destinations.
TRANSITIONS: dict[str, frozenset[str]] = {
    OPEN: frozenset({TRIAGED, RESOLVING, RESOLVED, REOPENED, DEFERRED}),
    TRIAGED: frozenset({ASSIGNED, RESOLVING, RESOLVED, REOPENED, OPEN, DEFERRED}),
    ASSIGNED: frozenset({RESOLVING, RESOLVED, TRIAGED, DEFERRED}),
    RESOLVING: frozenset({RESOLVED, TRIAGED, DEFERRED}),
    RESOLVED: frozenset({REOPENED}),
    REOPENED: frozenset({TRIAGED, RESOLVING, RESOLVED, DEFERRED}),
    DEFERRED: frozenset({TRIAGED, RESOLVING, RESOLVED, REOPENED}),
}


def canonicalize(status: str | None) -> str:
    """Map a stored status to its canonical lifecycle form."""
    if not status:
        return OPEN
    s = status.lower().strip()
    return LEGACY_MAP.get(s, s)


@dataclass(frozen=True)
class TransitionError(ValueError):
    current: str
    target: str
    message: str


def can_transition(current: str | None, target: str) -> bool:
    src = canonicalize(current)
    tgt = target.lower().strip()
    return tgt in TRANSITIONS.get(src, frozenset())


def validate_transition(current: str | None, target: str) -> str:
    """Return the canonical target state if the transition is legal."""
    tgt = target.lower().strip()
    if not can_transition(current, tgt):
        src = canonicalize(current)
        raise TransitionError(
            current=src,
            target=tgt,
            message=f"Invalid detection transition: {src} -> {tgt}",
        )
    return tgt


def available_transitions(current: str | None) -> list[str]:
    src = canonicalize(current)
    return sorted(TRANSITIONS.get(src, frozenset()))
