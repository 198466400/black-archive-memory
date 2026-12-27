"""Black Archive: governed memory foundation."""

from dataclasses import dataclass
from hashlib import sha256
import json


@dataclass(frozen=True)
class MemoryRecord:
    project_id: str
    content: str
    evidence_ref: str
    status: str = "hypothesis"

    def fingerprint(self) -> str:
        payload = {
            "project_id": self.project_id,
            "content": self.content,
            "evidence_ref": self.evidence_ref,
            "status": self.status,
        }
        return sha256(
            json.dumps(payload, sort_keys=True).encode()
        ).hexdigest()


def may_read(record, authorized_projects):
    return bool(record.project_id) and (
        record.project_id in authorized_projects
    )


def may_execute_from_memory(record):
    # Memory is evidence, never execution authorization.
    return False
