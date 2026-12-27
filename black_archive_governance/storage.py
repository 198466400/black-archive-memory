"""Black Archive persistent governed memory."""

import hashlib
import sqlite3
import uuid
from pathlib import Path

from black_archive_governance import MemoryRecord, may_read


SCHEMA = Path(__file__).with_name("schema.sql")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class MemoryStore:

    def __init__(self, database):
        self.database = str(database)

        Path(self.database).parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with self.connect() as db:
            db.executescript(
                SCHEMA.read_text(encoding="utf-8")
            )

    def connect(self):
        db = sqlite3.connect(
            self.database,
            timeout=10
        )

        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 10000")
        db.execute("PRAGMA journal_mode = WAL")

        return db

    def register_project(self, project_id, name):
        if not project_id or not name:
            raise ValueError("Project identity required")

        with self.connect() as db:
            db.execute(
                """
                INSERT INTO projects(project_id, name)
                VALUES (?, ?)
                """,
                (project_id, name)
            )

    def add_evidence(
        self,
        project_id,
        source_type,
        source_reference,
        evidence_hash
    ):
        if not source_type or not source_reference:
            raise ValueError("Evidence source required")

        if (
            len(evidence_hash) != 64
            or any(c not in "0123456789abcdef"
                   for c in evidence_hash.lower())
        ):
            raise ValueError("SHA-256 evidence hash required")

        evidence_id = str(uuid.uuid4())

        with self.connect() as db:
            db.execute(
                """
                INSERT INTO evidence(
                    evidence_id,
                    project_id,
                    source_type,
                    source_reference,
                    evidence_hash
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    project_id,
                    source_type,
                    source_reference,
                    evidence_hash.lower()
                )
            )

        return evidence_id

    def add_memory(
        self,
        project_id,
        content,
        evidence_id=None,
        status="hypothesis"
    ):
        if not project_id or not content:
            raise ValueError("Project and content required")

        if status not in (
            "hypothesis",
            "observed",
            "verified",
            "rejected"
        ):
            raise ValueError("Invalid verification status")

        if status == "verified" and not evidence_id:
            raise ValueError(
                "Verified memory requires evidence"
            )

        memory_id = str(uuid.uuid4())
        content_hash = digest(content)

        with self.connect() as db:
            db.execute(
                """
                INSERT INTO memories(
                    memory_id,
                    project_id,
                    content,
                    evidence_id,
                    verification_status,
                    content_hash
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    memory_id,
                    project_id,
                    content,
                    evidence_id,
                    status,
                    content_hash
                )
            )

        return memory_id

    def retrieve(
        self,
        project_id,
        authorized_projects
    ):
        if not project_id:
            raise PermissionError("Project required")

        if project_id not in authorized_projects:
            raise PermissionError(
                "Project access denied"
            )

        with self.connect() as db:
            rows = db.execute(
                """
                SELECT *
                FROM memories
                WHERE project_id = ?
                ORDER BY created_at, memory_id
                """,
                (project_id,)
            ).fetchall()

        results = []

        for row in rows:
            record = MemoryRecord(
                project_id=row["project_id"],
                content=row["content"],
                evidence_ref=row["evidence_id"] or "",
                status=row["verification_status"]
            )

            if may_read(record, authorized_projects):
                results.append(dict(row))

        return results

    def verify_memory(self, memory_id):
        with self.connect() as db:
            row = db.execute(
                """
                SELECT content, content_hash
                FROM memories
                WHERE memory_id = ?
                """,
                (memory_id,)
            ).fetchone()

        if row is None:
            return False

        return digest(row["content"]) == row["content_hash"]

    def integrity_check(self):
        with self.connect() as db:
            result = db.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            foreign_key_errors = db.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()

        return {
            "sqlite_integrity": result,
            "foreign_key_errors": len(foreign_key_errors),
            "valid": (
                result == "ok"
                and len(foreign_key_errors) == 0
            )
        }
