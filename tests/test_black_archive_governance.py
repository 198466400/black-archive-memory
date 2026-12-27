from black_archive_governance import (
    MemoryRecord,
    may_read,
    may_execute_from_memory,
)


def test_authorized_project_access():
    record = MemoryRecord(
        project_id="IRONCLAD",
        content="Verified finding",
        evidence_ref="LEDGER-001",
        status="verified",
    )

    assert may_read(record, {"IRONCLAD"})


def test_cross_project_isolation():
    record = MemoryRecord(
        project_id="IRONCLAD",
        content="Sensitive finding",
        evidence_ref="LEDGER-002",
    )

    assert not may_read(record, {"OTHER"})


def test_empty_project_denied():
    record = MemoryRecord(
        project_id="",
        content="Unscoped memory",
        evidence_ref="LEDGER-003",
    )

    assert not may_read(record, {"", "IRONCLAD"})


def test_fingerprint_deterministic():
    record = MemoryRecord(
        project_id="IRONCLAD",
        content="Diagnostic evidence",
        evidence_ref="LEDGER-004",
    )

    first = record.fingerprint()
    second = record.fingerprint()

    assert first == second
    assert len(first) == 64


def test_memory_never_authorizes_execution():
    record = MemoryRecord(
        project_id="IRONCLAD",
        content="Repair recommendation",
        evidence_ref="LEDGER-005",
        status="verified",
    )

    assert may_execute_from_memory(record) is False


def test_default_status_is_hypothesis():
    record = MemoryRecord(
        project_id="IRONCLAD",
        content="Unverified observation",
        evidence_ref="LEDGER-006",
    )

    assert record.status == "hypothesis"
