import pytest

from black_archive_governance.authorization import (
    AuthorizationEngine,
    AuthorizationDenied,
)


@pytest.fixture
def engine(tmp_path):
    return AuthorizationEngine(
        tmp_path / "authorization.sqlite"
    )


def prepare(engine):
    engine.register_actor("dakota")
    engine.grant(
        "dakota",
        "IRONCLAD",
        "memory.create",
    )


def test_default_deny(engine):
    engine.register_actor("dakota")

    assert not engine.check(
        "dakota",
        "IRONCLAD",
        "memory.read",
    )


def test_project_permission(engine):
    prepare(engine)

    assert engine.check(
        "dakota",
        "IRONCLAD",
        "memory.create",
    )


def test_cross_project_denied(engine):
    prepare(engine)

    assert not engine.check(
        "dakota",
        "OTHER",
        "memory.create",
    )


def test_unknown_actor_denied(engine):
    assert not engine.check(
        "unknown",
        "IRONCLAD",
        "memory.read",
    )


def test_approval_required(engine):
    prepare(engine)

    with pytest.raises(AuthorizationDenied):
        engine.execute_authorized(
            "invalid",
            "dakota",
            "IRONCLAD",
            "memory.create",
            "MEM-001",
            {"content": "test"},
        )


def test_authorized_operation(engine):
    prepare(engine)

    payload = {"content": "Verified memory"}

    approval = engine.request_approval(
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        payload,
    )

    operation = engine.execute_authorized(
        approval,
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        payload,
    )

    assert operation
    assert engine.verify_audit()


def test_replay_denied(engine):
    prepare(engine)

    payload = {"content": "test"}

    approval = engine.request_approval(
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        payload,
    )

    args = (
        approval,
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        payload,
    )

    engine.execute_authorized(*args)

    with pytest.raises(AuthorizationDenied):
        engine.execute_authorized(*args)


def test_payload_tampering_denied(engine):
    prepare(engine)

    approval = engine.request_approval(
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        {"content": "original"},
    )

    with pytest.raises(AuthorizationDenied):
        engine.execute_authorized(
            approval,
            "dakota",
            "IRONCLAD",
            "memory.create",
            "MEM-001",
            {"content": "modified"},
        )


def test_expired_approval_denied(engine):
    prepare(engine)

    payload = {"content": "test"}

    approval = engine.request_approval(
        "dakota",
        "IRONCLAD",
        "memory.create",
        "MEM-001",
        payload,
    )

    with engine.connect() as db:
        db.execute(
            "BEGIN IMMEDIATE"
        )
        db.execute(
            """
            UPDATE ba_approvals
            SET expires_at = ?
            WHERE approval_id = ?
            """,
            (
                "2000-01-01T00:00:00+00:00",
                approval,
            )
        )
        db.commit()

    with pytest.raises(AuthorizationDenied):
        engine.execute_authorized(
            approval,
            "dakota",
            "IRONCLAD",
            "memory.create",
            "MEM-001",
            payload,
        )


def test_audit_integrity(engine):
    prepare(engine)

    assert engine.verify_audit()


def test_audit_tampering_detected(engine):
    prepare(engine)

    with engine.connect() as db:
        db.execute(
            "BEGIN IMMEDIATE"
        )
        db.execute(
            """
            UPDATE ba_audit
            SET decision = 'tampered'
            WHERE sequence = 1
            """
        )
        db.commit()

    assert not engine.verify_audit()


def test_persistence_after_restart(engine):
    prepare(engine)

    reopened = AuthorizationEngine(
        engine.database
    )

    assert reopened.check(
        "dakota",
        "IRONCLAD",
        "memory.create",
    )
