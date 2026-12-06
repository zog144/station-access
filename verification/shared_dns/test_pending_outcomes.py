"""Keep real controller pending states in scheduled-worker receipts.

The Django controller, SQLite ledgers and DNS engine are real. Provider reads,
writes and host observations use the existing isolated shared-worker fixture.
"""
import json
from unittest.mock import patch

import pytest

from zog.network_register.contracts import NetworkError
from zog.network_register.ledger import OperationLedger
from verification.shared_dns import test_worker as fixture


@pytest.fixture
def controller(db):
    case = fixture.SharedWorkerTests(methodName="runTest")
    try:
        case.setUp()
        yield case
    finally:
        case.doCleanups()


@pytest.mark.parametrize("scope", ["primary", "additional"])
@pytest.mark.parametrize("pending_state", ["prepared", "verifying"])
def test_pending_receipt_preserves_state_and_never_replays_write(
        controller, scope, pending_state):
    case = controller
    provider = case.provider if scope == "primary" else case.extra
    path = case.root / (
        "dns-ledger-" + case.reviewed["review_id"] + ".sqlite3"
        if scope == "primary" else "additional.sqlite3"
    )
    original_list = provider.list_records
    reads = 0

    def list_records(*args, **kwargs):
        nonlocal reads
        reads += 1
        # Planning succeeds; the subsequent pre-dispatch read is delayed.
        if pending_state == "prepared" and reads == 2:
            raise NetworkError("transient", retry_after=600)
        return original_list(*args, **kwargs)

    if pending_state == "verifying":
        # The fake provider applies the write before returning a rate-limit
        # response. Its outcome must be verified later, never sent again.
        provider.error = NetworkError("rate-limit", retry_after=600)

    with patch.object(provider, "list_records", side_effect=list_records):
        result = case.run_cycle(inspect_only=False)
        operation, = case.operations(path)
        assert operation["state"] == pending_state
        assert operation["next_check_at"] is not None
        assert len(provider.calls) == (0 if pending_state == "prepared" else 1)
        assert result["status"] == "attention", result
        assert result["reason"] == "ok"
        assert result["counts"] == {pending_state: 1, "synchronized": 2}
        receipt = case.receipts / (result["run_id"] + ".result.json")
        original_receipt = receipt.read_bytes()
        assert json.loads(original_receipt) == result

        # A fresh invocation before the recorded due time retains the exact
        # operation and does not query or write that provider again.
        before_reads = reads
        repeated = case.run_cycle(inspect_only=False)
        assert repeated["status"] == "attention", repeated
        assert repeated["counts"] == result["counts"]
        assert case.operations(path) == [operation]
        assert reads == before_reads
        assert len(provider.calls) == (0 if pending_state == "prepared" else 1)
        assert receipt.read_bytes() == original_receipt

        # Advance only the ledger's clock through its existing scheduling
        # boundary; keep the original operation ID and provider state.
        provider.error = None
        with patch.object(OperationLedger, "_now",
                          return_value=operation["next_check_at"] + 1):
            recovered = case.run_cycle(inspect_only=False)
        assert recovered["status"] == "succeeded", recovered
        assert recovered["counts"] == {"synchronized": 3}
        finished, = case.operations(path)
        assert finished["request_id"] == operation["request_id"]
        assert finished["state"] == "succeeded"
        assert len(provider.calls) == 1
        assert [len(calls) for calls in case.writes()] == [1, 1, 1]
        assert receipt.read_bytes() == original_receipt
