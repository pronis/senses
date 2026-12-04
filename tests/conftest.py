import pytest

from pronis_senses.config import Config
from pronis_senses.queue import SenseQueue

TOKEN = "shared-local-token"


@pytest.fixture
def queue_path(tmp_path):
    return tmp_path / "queue.db"


@pytest.fixture
def queue(queue_path):
    q = SenseQueue(queue_path)
    yield q
    q.close()


@pytest.fixture
def config(queue_path):
    return Config(tokens={"gateway": TOKEN}, host="127.0.0.1", port=0, queue_path=str(queue_path))


def event_body(**over):
    body = {
        "source": "dbus-notify",
        "kind": "notification",
        "payload": {"app": "Signal", "body": "hi"},
        "urgency": 0.4,
        "sender": "sam",
    }
    body.update(over)
    return body
