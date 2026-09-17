"""
Tests for the UEBA detection lifecycle state machine.
"""

import pytest
from lifecycle import (
    ASSIGNED,
    DEFERRED,
    OPEN,
    REOPENED,
    RESOLVED,
    RESOLVING,
    TRIAGED,
    TransitionError,
    available_transitions,
    can_transition,
    canonicalize,
    validate_transition,
)


class TestCanonicalize:
    def test_legacy_statuses(self):
        assert canonicalize("acknowledged") == TRIAGED
        assert canonicalize("investigating") == RESOLVING
        assert canonicalize("false_positive") == RESOLVED

    def test_empty_falls_back_to_open(self):
        assert canonicalize(None) == OPEN
        assert canonicalize("") == OPEN

    def test_normal_status_passthrough(self):
        assert canonicalize("AsSiGnEd") == ASSIGNED


class TestTransitions:
    @pytest.mark.parametrize(
        "src,target",
        [
            (OPEN, TRIAGED),
            (OPEN, RESOLVING),
            (OPEN, RESOLVED),
            (OPEN, DEFERRED),
            (TRIAGED, ASSIGNED),
            (TRIAGED, RESOLVING),
            (TRIAGED, DEFERRED),
            (ASSIGNED, RESOLVING),
            (ASSIGNED, DEFERRED),
            (RESOLVING, RESOLVED),
            (RESOLVING, DEFERRED),
            (REOPENED, TRIAGED),
            (REOPENED, RESOLVED),
            (RESOLVED, REOPENED),
            (DEFERRED, TRIAGED),
            (DEFERRED, RESOLVED),
        ],
    )
    def test_valid(self, src, target):
        assert can_transition(src, target)
        assert validate_transition(src, target) == target

    @pytest.mark.parametrize(
        "src,target",
        [
            (OPEN, ASSIGNED),  # cannot skip triage
            (RESOLVED, TRIAGED),  # must reopen first
            (RESOLVED, DEFERRED),  # resolved detections must reopen
            (ASSIGNED, OPEN),
            (DEFERRED, ASSIGNED),  # must re-enter triage before assignment
        ],
    )
    def test_invalid_raises(self, src, target):
        assert not can_transition(src, target)
        with pytest.raises(TransitionError):
            validate_transition(src, target)

    def test_legacy_source_canonicalized(self):
        assert can_transition("acknowledged", ASSIGNED)
        assert can_transition("investigating", RESOLVED)
        assert not can_transition("false_positive", TRIAGED)

    def test_available_transitions(self):
        avail = set(available_transitions(RESOLVED))
        assert REOPENED in avail
        assert TRIAGED not in avail
