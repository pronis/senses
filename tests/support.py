"""Fakes the door-side tests share: an ingest door on a tmp queue and an ActivityWatch stand-in.

The addon's own copy lives in hai-senses-sources/tests/test_activitywatch.py; this one serves the
dream gate, the machine adapter and the batch test that stay with the core senses.
"""

import json
import re
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from conftest import TOKEN

from pronis_senses.config import Config
from pronis_senses.ingest import IngestServer
from pronis_senses.queue import SenseQueue

AFK_BUCKET = "aw-watcher-afk_host"
WINDOW_BUCKET = "aw-watcher-window_host"

BUCKETS = {
    AFK_BUCKET: {"type": "afkstatus", "hostname": socket.gethostname()},
    WINDOW_BUCKET: {"type": "currentwindow", "hostname": socket.gethostname()},
}


@contextmanager
def running_ingest(queue_path):
    config = Config(tokens={"gateway": TOKEN}, host="127.0.0.1", port=0, queue_path=str(queue_path))
    queue = SenseQueue(config.queue_path)
    server = IngestServer(config, queue)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, queue
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        queue.close()


@contextmanager
def running_aw(events: dict[str, list]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path.rstrip("/") == "/api/0/buckets" or self.path == "/api/0/buckets/":
                self._json(200, BUCKETS)
                return
            match = re.match(r"^/api/0/buckets/([^/]+)/events", self.path)
            if match and match.group(1) in events:
                self._json(200, events[match.group(1)])
                return
            self._json(404, {"error": "not found"})

        def _json(self, status: int, body) -> None:
            blob = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

        def log_message(self, fmt, *args) -> None:  # keep test output quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def afk_event(status: str, ts: str, duration: float = 5.0) -> dict:
    return {"timestamp": ts, "duration": duration, "data": {"status": status}}


def window_event(app: str, title: str, ts: str, duration: float = 3.0) -> dict:
    return {"timestamp": ts, "duration": duration, "data": {"app": app, "title": title}}
