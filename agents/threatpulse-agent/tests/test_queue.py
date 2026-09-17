"""Tests for DiskQueue."""

import tempfile
from pathlib import Path

import pytest

from threatpulse_agent.queue.disk_queue import DiskQueue


@pytest.fixture
def queue():
    tmp = tempfile.mktemp(suffix=".db")
    q = DiskQueue(tmp)
    yield q
    q.close()
    Path(tmp).unlink(missing_ok=True)


def test_put_and_claim(queue: DiskQueue):
    qid = queue.put({"message": "test"})
    assert qid > 0
    batch = queue.claim(batch_size=10)
    assert len(batch) == 1
    assert batch[0]["payload"]["message"] == "test"
    assert batch[0]["id"] == qid


def test_ack_removes_entry(queue: DiskQueue):
    _qid = queue.put({"message": "test"})
    batch = queue.claim(batch_size=10)
    queue.ack(batch[0]["id"])
    assert queue.depth() == 0


def test_fail_increments_retries(queue: DiskQueue):
    queue.put({"message": "test"})
    batch = queue.claim(batch_size=10)
    queue.fail(batch[0]["id"], "test error")
    batch2 = queue.claim(batch_size=10)
    assert len(batch2) == 1  # retries < max


def test_exhaust_retries(queue: DiskQueue):
    queue.put({"message": "test"})
    for _ in range(queue._max_retries + 1):
        batch = queue.claim(batch_size=10)
        if batch:
            queue.fail(batch[0]["id"], "error")
    assert queue.depth() == 0
    assert queue.dead_letters() >= 1


def test_put_batch(queue: DiskQueue):
    count = queue.put_batch([{"n": i} for i in range(50)])
    assert count == 50
    batch = queue.claim(batch_size=100)
    assert len(batch) == 50


def test_empty_queue(queue: DiskQueue):
    assert queue.depth() == 0
    batch = queue.claim(batch_size=10)
    assert len(batch) == 0


def test_ack_batch(queue: DiskQueue):
    queue.put_batch([{"n": i} for i in range(10)])
    batch = queue.claim(batch_size=10)
    ids = [b["id"] for b in batch]
    queue.ack_batch(ids)
    assert queue.depth() == 0


def test_fail_batch(queue: DiskQueue):
    queue.put_batch([{"n": i} for i in range(10)])
    batch = queue.claim(batch_size=10)
    failures = [(b["id"], "err") for b in batch]
    queue.fail_batch(failures)
    batch2 = queue.claim(batch_size=10)
    assert len(batch2) == 10
