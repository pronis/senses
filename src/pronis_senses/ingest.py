"""The ingest door on :18702 — one authenticated POST, tainted, queued.

Stdlib HTTP only: a sense event is a small JSON body arriving from a local
adapter, and the whole contract is one route.
"""

from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pronis_senses.auth import principal
from pronis_senses.config import MAX_BODY_BYTES, Config
from pronis_senses.event import InvalidEvent, SenseEvent
from pronis_senses.queue import SenseQueue

ENDPOINT = "/v1/senses/event"
HEALTH = "/healthz"

log = logging.getLogger("hai_senses.ingest")


class _Handler(BaseHTTPRequestHandler):
    server_version = "hai-senses/0.1"
    protocol_version = "HTTP/1.1"

    @property
    def _server(self) -> IngestServer:
        return self.server  # type: ignore[return-value]

    def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler's dispatch names
        if self.path.split("?")[0] != HEALTH:
            self._json(404, {"error": "no such endpoint"})
            return
        if not self._authorized():
            return
        self._json(200, {"ok": True, "pending": self._server.queue.pending()})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?")[0] != ENDPOINT:
            self._json(404, {"error": "no such endpoint"})
            return
        if not self._authorized():
            return
        try:
            length = int(self.headers.get("content-length", "0"))
        except ValueError:
            self._json(400, {"error": "bad content-length"})
            return
        if length > MAX_BODY_BYTES:
            self._json(413, {"error": f"body over {MAX_BODY_BYTES} bytes"})
            return
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "body must be JSON"})
            return
        try:
            event = SenseEvent.parse(body)
        except InvalidEvent as exc:
            self._json(400, {"error": str(exc)})
            return
        event_id, deduped = self._server.queue.append(event)
        self._json(202, {"id": event_id, "deduped": deduped, "taint": event.taint})

    def _authorized(self) -> bool:
        if principal(self.headers, self._server.config.tokens) is not None:
            return True
        # Rule 5: no body is read and nothing is queued from an unauthenticated caller.
        self._json(401, {"error": "local token required"})
        return False

    def _json(self, status: int, body: dict[str, Any]) -> None:
        blob = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)

    def log_message(self, fmt: str, *args: Any) -> None:
        # Never the body: a sense payload is EXTERNAL content, not log material.
        log.debug("%s %s", self.address_string(), fmt % args)


class IngestServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, config: Config, queue: SenseQueue) -> None:
        self.config = config
        self.queue = queue
        super().__init__((config.host, config.port), _Handler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


def serve(config: Config | None = None) -> None:
    config = Config.from_env() if config is None else config
    queue = SenseQueue(config.queue_path)
    server = IngestServer(config, queue)
    log.info("senses ingest on %s%s", server.url, ENDPOINT)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        queue.close()
