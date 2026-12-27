"""Black Archive deterministic authorization engine.

Authorization is separate from memory retrieval.

This module provides:
- Project-scoped actor grants
- Expiring permissions
- Single-use mutation approvals
- Idempotency and replay protection
- SHA-256 hash-chained audit events

The caller is responsible for authenticating actor identity.
"""

import hashlib
import hmac
import json
import sqlite3
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):
    return value.isoformat(timespec="microseconds")


def canonical(payload):
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def sha256(value):
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def require_identity(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} required")
    return value


class AuthorizationDenied(PermissionError):
    pass



class ManagedSQLiteConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(
                exc_type,
                exc_value,
                traceback,
            )
        finally:
            self.close()


class AuthorizationEngine:


    OPERATIONS = frozenset({
        "memory.read",
        "memory.create",
        "memory.update",
        "memory.delete",
        "evidence.read",
        "evidence.create",
    })

    MUTATIONS = frozenset({
        "memory.create",
        "memory.update",
        "memory.delete",
        "evidence.create",
    })

    def __init__(self, database):
        self.database = str(database)

        Path(self.database).parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize()

    def connect(self):
        db = sqlite3.connect(
            self.database,
            timeout=10,
            isolation_level=None,
            factory=ManagedSQLiteConnection,
        )

        db.row_factory = sqlite3.Row

        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 10000")

        return db

    def initialize(self):
        db = self.connect()

        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS ba_actors (
                    actor_id TEXT PRIMARY KEY,
                    active INTEGER NOT NULL DEFAULT 1
                        CHECK(active IN (0,1))
                );

                CREATE TABLE IF NOT EXISTS ba_grants (
                    grant_id TEXT PRIMARY KEY,
                    actor_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                        CHECK(revoked IN (0,1)),
                    FOREIGN KEY(actor_id)
                        REFERENCES ba_actors(actor_id),
                    UNIQUE(
                        actor_id,
                        project_id,
                        operation
                    )
                );

                CREATE TABLE IF NOT EXISTS ba_approvals (
                    approval_id TEXT PRIMARY KEY,
                    actor_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0
                        CHECK(revoked IN (0,1)),
                    FOREIGN KEY(actor_id)
                        REFERENCES ba_actors(actor_id)
                );

                CREATE TABLE IF NOT EXISTS ba_operations (
                    operation_id TEXT PRIMARY KEY,
                    approval_id TEXT NOT NULL UNIQUE,
                    actor_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(approval_id)
                        REFERENCES ba_approvals(approval_id)
                );

                CREATE TABLE IF NOT EXISTS ba_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    actor_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reference_id TEXT,
                    created_at TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS ba_grants_lookup
                ON ba_grants(
                    actor_id,
                    project_id,
                    operation
                );

                CREATE INDEX IF NOT EXISTS ba_approvals_lookup
                ON ba_approvals(
                    actor_id,
                    project_id,
                    operation
                );
            """)
        finally:
            db.close()

    def _audit(
        self,
        db,
        actor_id,
        project_id,
        operation,
        decision,
        reference_id=None,
    ):
        previous = db.execute(
            """
            SELECT event_hash
            FROM ba_audit
            ORDER BY sequence DESC
            LIMIT 1
            """
        ).fetchone()

        previous_hash = (
            previous["event_hash"]
            if previous else "0" * 64
        )

        event = {
            "event_id": str(uuid.uuid4()),
            "actor_id": actor_id,
            "project_id": project_id,
            "operation": operation,
            "decision": decision,
            "reference_id": reference_id,
            "created_at": timestamp(utc_now()),
            "previous_hash": previous_hash,
        }

        event_hash = sha256(canonical(event))

        db.execute(
            """
            INSERT INTO ba_audit(
                event_id,
                actor_id,
                project_id,
                operation,
                decision,
                reference_id,
                created_at,
                previous_hash,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["event_id"],
                actor_id,
                project_id,
                operation,
                decision,
                reference_id,
                event["created_at"],
                previous_hash,
                event_hash,
            )
        )

        return event_hash

    def register_actor(self, actor_id):
        require_identity(actor_id, "Actor")

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            db.execute(
                """
                INSERT INTO ba_actors(actor_id)
                VALUES (?)
                """,
                (actor_id,)
            )

            self._audit(
                db,
                actor_id,
                "SYSTEM",
                "actor.register",
                "approved",
            )

            db.commit()

    def grant(
        self,
        actor_id,
        project_id,
        operation,
        ttl_seconds=3600,
    ):
        require_identity(actor_id, "Actor")
        require_identity(project_id, "Project")

        if operation not in self.OPERATIONS:
            raise ValueError("Unsupported operation")

        if not isinstance(ttl_seconds, int) or not (
            1 <= ttl_seconds <= 86400
        ):
            raise ValueError("Invalid grant lifetime")

        expires = timestamp(
            utc_now() + timedelta(seconds=ttl_seconds)
        )

        grant_id = str(uuid.uuid4())

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            db.execute(
                """
                INSERT INTO ba_grants(
                    grant_id,
                    actor_id,
                    project_id,
                    operation,
                    expires_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(
                    actor_id,
                    project_id,
                    operation
                )
                DO UPDATE SET
                    expires_at=excluded.expires_at,
                    revoked=0
                """,
                (
                    grant_id,
                    actor_id,
                    project_id,
                    operation,
                    expires,
                )
            )

            self._audit(
                db,
                actor_id,
                project_id,
                "grant.create",
                "approved",
            )

            db.commit()

    def _allowed(
        self,
        db,
        actor_id,
        project_id,
        operation,
    ):
        row = db.execute(
            """
            SELECT 1
            FROM ba_grants g
            JOIN ba_actors a
              ON a.actor_id = g.actor_id
            WHERE g.actor_id = ?
              AND g.project_id = ?
              AND g.operation = ?
              AND g.revoked = 0
              AND a.active = 1
              AND g.expires_at > ?
            LIMIT 1
            """,
            (
                actor_id,
                project_id,
                operation,
                timestamp(utc_now()),
            )
        ).fetchone()

        return row is not None

    def check(
        self,
        actor_id,
        project_id,
        operation,
    ):
        require_identity(actor_id, "Actor")
        require_identity(project_id, "Project")

        if operation not in self.OPERATIONS:
            return False

        db = self.connect()

        try:
            return self._allowed(
                db,
                actor_id,
                project_id,
                operation,
            )
        finally:
            db.close()

    def request_approval(
        self,
        actor_id,
        project_id,
        operation,
        resource_id,
        payload,
        ttl_seconds=300,
    ):
        require_identity(resource_id, "Resource")

        if operation not in self.MUTATIONS:
            raise AuthorizationDenied(
                "Mutation approval required"
            )

        if not isinstance(ttl_seconds, int) or not (
            1 <= ttl_seconds <= 3600
        ):
            raise ValueError("Invalid approval lifetime")

        approval_id = str(uuid.uuid4())
        payload_hash = sha256(canonical(payload))

        expires = timestamp(
            utc_now() + timedelta(seconds=ttl_seconds)
        )

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            if not self._allowed(
                db,
                actor_id,
                project_id,
                operation,
            ):
                self._audit(
                    db,
                    actor_id,
                    project_id,
                    operation,
                    "denied",
                )

                db.commit()

                raise AuthorizationDenied(
                    "Project permission denied"
                )

            db.execute(
                """
                INSERT INTO ba_approvals(
                    approval_id,
                    actor_id,
                    project_id,
                    operation,
                    resource_id,
                    payload_hash,
                    expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    actor_id,
                    project_id,
                    operation,
                    resource_id,
                    payload_hash,
                    expires,
                )
            )

            self._audit(
                db,
                actor_id,
                project_id,
                operation,
                "requested",
                approval_id,
            )

            db.commit()

        return approval_id

    def execute_authorized(
        self,
        approval_id,
        actor_id,
        project_id,
        operation,
        resource_id,
        payload,
    ):
        """Consume an approval and record a governed decision.

        This records authorization consumption.
        It does not execute an external filesystem change.
        """

        payload_hash = sha256(canonical(payload))

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            approval = db.execute(
                """
                SELECT *
                FROM ba_approvals
                WHERE approval_id = ?
                """,
                (approval_id,)
            ).fetchone()

            valid = (
                approval is not None
                and approval["actor_id"] == actor_id
                and approval["project_id"] == project_id
                and approval["operation"] == operation
                and approval["resource_id"] == resource_id
                and hmac.compare_digest(
                    approval["payload_hash"],
                    payload_hash,
                )
                and approval["expires_at"] > timestamp(
                    utc_now()
                )
                and approval["used_at"] is None
                and approval["revoked"] == 0
                and self._allowed(
                    db,
                    actor_id,
                    project_id,
                    operation,
                )
            )

            if not valid:
                self._audit(
                    db,
                    actor_id,
                    project_id,
                    operation,
                    "denied",
                    approval_id,
                )

                db.commit()

                raise AuthorizationDenied(
                    "Invalid, expired, or reused approval"
                )

            operation_id = str(uuid.uuid4())
            now = timestamp(utc_now())

            db.execute(
                """
                UPDATE ba_approvals
                SET used_at = ?
                WHERE approval_id = ?
                  AND used_at IS NULL
                """,
                (now, approval_id)
            )

            db.execute(
                """
                INSERT INTO ba_operations(
                    operation_id,
                    approval_id,
                    actor_id,
                    project_id,
                    operation,
                    resource_id,
                    payload_hash,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operation_id,
                    approval_id,
                    actor_id,
                    project_id,
                    operation,
                    resource_id,
                    payload_hash,
                    now,
                )
            )

            self._audit(
                db,
                actor_id,
                project_id,
                operation,
                "authorized",
                operation_id,
            )

            db.commit()

        return operation_id

    def verify_audit(self):
        db = self.connect()

        try:
            rows = db.execute(
                """
                SELECT *
                FROM ba_audit
                ORDER BY sequence
                """
            ).fetchall()
        finally:
            db.close()

        previous = "0" * 64

        for row in rows:
            event = {
                "event_id": row["event_id"],
                "actor_id": row["actor_id"],
                "project_id": row["project_id"],
                "operation": row["operation"],
                "decision": row["decision"],
                "reference_id": row["reference_id"],
                "created_at": row["created_at"],
                "previous_hash": row["previous_hash"],
            }

            expected = sha256(canonical(event))

            if row["previous_hash"] != previous:
                return False

            if not hmac.compare_digest(
                expected,
                row["event_hash"],
            ):
                return False

            previous = row["event_hash"]

        return True
