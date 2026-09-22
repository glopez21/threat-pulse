"""Unit tests for the ops-metrics helper logic (database-free)."""

import pytest
from app.services.ops_metrics import counts_as_triage


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("triaged", True),
        ("assigned", True),
        ("resolving", True),
        ("resolved", True),
        ("escalated", True),
        ("deferred", True),
        ("new", False),
        ("open", False),
        ("in_augur", False),
        ("reopened", False),
        ("closed_by_augur", False),
        ("unknown-target", False),
    ],
)
def test_counts_as_triage(target, expected):
    assert counts_as_triage(target) is expected
