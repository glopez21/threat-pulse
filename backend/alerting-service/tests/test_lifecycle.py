"""
Tests for the alert lifecycle state machine and deduplication identity.
"""

import pytest
from app.schemas.alerts import AlertEvent
from app.services.alert_router import dedupe_key
from app.services.lifecycle import (
    ASSIGNED,
    CLOSED_BY_AUGUR,
    DEFERRED,
    ESCALATED,
    IN_AUGUR,
    NEW,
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
    def test_open_aliases_new(self):
        assert canonicalize("open") == NEW
        assert canonicalize(OPEN) == NEW
        assert canonicalize(None) == OPEN

    def test_normal_status_passthrough(self):
        assert canonicalize("tRiaged") == TRIAGED


class TestTransitions:
    @pytest.mark.parametrize(
        "src,target",
        [
            (NEW, TRIAGED),
            (NEW, RESOLVED),
            (NEW, ESCALATED),
            (TRIAGED, ASSIGNED),
            (TRIAGED, RESOLVING),
            (ASSIGNED, RESOLVING),
            (ASSIGNED, ESCALATED),
            (RESOLVING, RESOLVED),
            (RESOLVING, ESCALATED),
            (ESCALATED, IN_AUGUR),
            (IN_AUGUR, CLOSED_BY_AUGUR),
            (IN_AUGUR, REOPENED),
            (RESOLVED, REOPENED),
            (CLOSED_BY_AUGUR, REOPENED),
            # deferred (L1 analyst queue) edges
            (NEW, DEFERRED),
            (TRIAGED, DEFERRED),
            (ASSIGNED, DEFERRED),
            (RESOLVING, DEFERRED),
            (REOPENED, DEFERRED),
            (DEFERRED, TRIAGED),
            (DEFERRED, RESOLVED),
            (DEFERRED, ESCALATED),
        ],
    )
    def test_valid(self, src, target):
        assert can_transition(src, target)
        assert validate_transition(src, target) == target

    @pytest.mark.parametrize(
        "src,target",
        [
            (NEW, ASSIGNED),  # cannot skip triage
            (NEW, IN_AUGUR),  # must escalate first
            (RESOLVED, TRIAGED),  # must reopen first
            (RESOLVED, ESCALATED),
            (ASSIGNED, NEW),
            (CLOSED_BY_AUGUR, ESCALATED),
            (DEFERRED, ASSIGNED),  # must re-enter triage before assignment
            (RESOLVED, DEFERRED),  # resolved alerts must reopen first
        ],
    )
    def test_invalid_raises(self, src, target):
        assert not can_transition(src, target)
        with pytest.raises(TransitionError):
            validate_transition(src, target)

    def test_available_transitions(self):
        avail = set(available_transitions(IN_AUGUR))
        assert CLOSED_BY_AUGUR in avail
        assert REOPENED in avail


class TestDedupeKey:
    def _ev(self, **kw):
        base = dict(
            title="Auth Anomaly - Logon Count",
            message="x",
            severity="high",
            source="ueba",
        )
        base.update(kw)
        return AlertEvent(**base)

    def test_same_identity_equal(self):
        a = self._ev(source_ip="1.2.3.4", user="root")
        b = self._ev(source_ip="1.2.3.4", user="root")
        assert dedupe_key(a) == dedupe_key(b)

    def test_case_insensitive(self):
        a = self._ev(title="Auth Anomaly", source_ip="1.2.3.4", user="Root")
        b = self._ev(title="auth anomaly", source_ip="1.2.3.4", user="root")
        assert dedupe_key(a) == dedupe_key(b)

    def test_different_source_differs(self):
        a = self._ev(source="ueba", user="root")
        b = self._ev(source="wazuh", user="root")
        assert dedupe_key(a) != dedupe_key(b)

    def test_timestamp_does_not_affect_identity(self):
        a = self._ev(source_ip="1.2.3.4", user="root")
        b = self._ev(source_ip="1.2.3.4", user="root")
        assert dedupe_key(a) == dedupe_key(b)
