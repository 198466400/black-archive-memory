"""Black Archive localhost memory API."""

import hashlib
import hmac
import json
import os

from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer
)
from urllib.parse import urlsplit

from black_archive_governance.storage import MemoryStore


TOKEN = os.environ.get("BLACK_ARCHIVE_API_TOKEN", "")
DATABASE = os.environ.get(
    "BLACK_ARCHIVE_DB",
    "data/black_archive.sqlite"
)

if len(TOKEN) < 32:
    raise SystemExit(
        "BLACK_ARCHIVE_API_TOKEN must contain "
        "at least 32 characters"
    )

store = MemoryStore(DATABASE)


class Handler(BaseHTTPRequestHandler):

    def respond(self, status, payload):
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json"
        )
        self.send_header(
            "Cache-Control",
            "no-store"
        )
        self.send_header(
            "Content-Length",
            str(len(body))
        )
        self.end_headers()
        self.wfile.write(body)

    def authenticated(self):
        supplied = self.headers.get(
            "Authorization", ""
        )

        expected = "Bearer " + TOKEN

        return hmac.compare_digest(
            supplied.encode("utf-8"),
            expected.encode("utf-8")
        )

    def do_GET(self):
        if not self.authenticated():
            self.respond(
                401,
                {"error": "Authentication required"}
            )
            return

        path = urlsplit(self.path).path

        if path == "/api/v1/health":
            self.respond(
                200,
                {
                    "service": "black-archive",
                    "status": "ready"
                }
            )
            return

        if path == "/api/v1/integrity":
            self.respond(
                200,
                store.integrity_check()
            )
            return

        self.respond(
            404,
            {"error": "Route unavailable"}
        )

    def do_POST(self):
        self.respond(
            405,
            {
                "error":
                "Mutations require a governed service API"
            }
        )


if __name__ == "__main__":
    server = ThreadingHTTPServer(
        ("127.0.0.1", 8790),
        Handler
    )

    print(
        "BLACK ARCHIVE listening on "
        "127.0.0.1:8790"
    )

    server.serve_forever()
