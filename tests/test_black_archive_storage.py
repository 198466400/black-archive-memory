import hashlib
import sqlite3

import pytest

from black_archive_governance.storage import MemoryStore


@pytest.fixture
def store(tmp_path):
    return MemoryStore(
        tmp_path / "governed.sqlite"
    )


def test_project_registration(store):
    store.register_project(
        "IRONCLAD",
        "IRONCLAD Security"
    )

    assert store.integrity_check()["valid"]


def test_memory_persistence(store):
    store.register_project(
        "IRONCLAD",
        "IRONCLAD Security"
    )

    memory_id = store.add_memory(
        "IRONCLAD",
        "Persistent diagnostic observation"
    )

    reopened = MemoryStore(store.database)

    records = reopened.retrieve(
        "IRONCLAD",
        {"IRONCLAD"}
    )

    assert len(records) == 1
    assert records[0]["memory_id"] == memory_id


def test_cross_project_isolation(store):
    store.register_project("A", "Project A")
    store.register_project("B", "Project B")

    store.add_memory("A", "Private A")

    with pytest.raises(PermissionError):
        store.retrieve("A", {"B"})

    assert store.retrieve("B", {"B"}) == []


def test_default_hypothesis(store):
    store.register_project("A", "Project A")

    store.add_memory("A", "Observation")

    record = store.retrieve("A", {"A"})[0]

    assert record["verification_status"] == "hypothesis"


def test_verified_requires_evidence(store):
    store.register_project("A", "Project A")

    with pytest.raises(ValueError):
        store.add_memory(
            "A",
            "Unsubstantiated claim",
            status="verified"
        )


def test_verified_with_evidence(store):
    store.register_project("A", "Project A")

    evidence = store.add_evidence(
        "A",
        "diagnostic",
        "LEDGER-001",
        hashlib.sha256(b"evidence").hexdigest()
    )

    store.add_memory(
        "A",
        "Verified diagnostic",
        evidence_id=evidence,
        status="verified"
    )

    assert store.retrieve("A", {"A"})[0][
        "verification_status"
    ] == "verified"


def test_cross_project_evidence_denied(store):
    store.register_project("A", "Project A")
    store.register_project("B", "Project B")

    evidence = store.add_evidence(
        "A",
        "diagnostic",
        "LEDGER-001",
        hashlib.sha256(b"evidence").hexdigest()
    )

    with pytest.raises(sqlite3.IntegrityError):
        store.add_memory(
            "B",
            "Cross-project reference",
            evidence_id=evidence
        )


def test_memory_hash_integrity(store):
    store.register_project("A", "Project A")

    memory_id = store.add_memory(
        "A",
        "Integrity protected content"
    )

    assert store.verify_memory(memory_id)


def test_tamper_detection(store):
    store.register_project("A", "Project A")

    memory_id = store.add_memory(
        "A",
        "Original content"
    )

    with store.connect() as db:
        db.execute(
            """
            UPDATE memories
            SET content = ?
            WHERE memory_id = ?
            """,
            ("Modified content", memory_id)
        )

    assert not store.verify_memory(memory_id)


def test_sqlite_integrity(store):
    store.register_project("A", "Project A")

    result = store.integrity_check()

    assert result["valid"]
    assert result["foreign_key_errors"] == 0
