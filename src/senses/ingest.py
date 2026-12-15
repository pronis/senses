"""The ingest door on :18702 — one authenticated POST, tainted, queued — and the health
panel's three routes, for the cockpit alone.

Stdlib HTTP only: a sense event is a small JSON body arriving from a local adapter.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from senses import health, settings
from senses.auth import GATEWAY, SURFACE, principal
from senses.config import MAX_BODY_BYTES, Config
from senses.event import InvalidEvent, SenseEvent
from senses.history import History
from senses.queue import SenseQueue

ENDPOINT = "/v1/senses/event"
HEALTH = "/healthz"
# This computer's checks and alerts, as opposed to HEALTH, which is this daemon's own pulse.
MACHINE_HEALTH = "/v1/senses/health"
HEALTH_SETTINGS = "/v1/senses/health/settings"
HEALTH_ALERTS = "/v1/senses/health/alerts"

log = logging.getLogger("senses.ingest")


class _Handler(BaseHTTPRequestHandler):
    server_version = "pronis-senses/0.1"
    protocol_version = "HTTP/1.1"

    @property
    def _server(self) -> IngestServer:
        return self.server  # type: ignore[return-value]

    def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler's dispatch names
        path = self.path.split("?")[0]
        if path == HEALTH:
            if self._authorized():
                self._json(200, {"ok": True, "pending": self._server.queue.pending()})
        elif path == MACHINE_HEALTH:
            if self._cockpit():
                self._health()
        else:
            self._json(404, {"error": "no such endpoint"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path not in (ENDPOINT, HEALTH_SETTINGS, HEALTH_ALERTS):
            self._json(404, {"error": "no such endpoint"})
            return
        if not (self._authorized() if path == ENDPOINT else self._cockpit()):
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
        if path != ENDPOINT:
            self._health(path, body)
            return
        try:
            event = SenseEvent.parse(body)
        except InvalidEvent as exc:
            self._json(400, {"error": str(exc)})
            return
        event_id, deduped = self._server.queue.append(event)
        self._json(202, {"id": event_id, "deduped": deduped, "taint": event.taint})

    def _health(self, path: str = MACHINE_HEALTH, asked: Any = None) -> None:
        """The panel's view, after the change it asked for, if any."""
        config = self._server.config
        file = settings.path({"PRONIS_SENSES_SETTINGS": config.settings_path})
        try:
            with closing(History(config.health_path)) as history:
                if path == HEALTH_SETTINGS:
                    with self._server.settings_lock:
                        settings.change(file, history.checks()[1], asked)
                elif path == HEALTH_ALERTS:
                    health.act(history, asked)
                self._json(200, health.view(history, file))
        except settings.InvalidChange as exc:
            self._json(400, {"error": str(exc)})
        except settings.SettingsError as exc:
            self._json(409, {"error": str(exc)})
        except (sqlite3.Error, OSError) as exc:
            self._json(503, {"error": f"the health history does not answer: {exc}"})

    def _cockpit(self) -> bool:
        """The cockpit only. A box still on the one shared token has no other name for it."""
        tokens = self._server.config.tokens
        who = principal(self.headers, tokens)
        if who == SURFACE or (who == GATEWAY and set(tokens) == {GATEWAY}):
            return True
        self._json(401 if who is None else 403, {"error": "for the cockpit only"})
        return False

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
        self.settings_lock = threading.Lock()  # two presses at once keep both changes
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
