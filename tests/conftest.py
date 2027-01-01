import pytest

from senses.config import Config
from senses.queue import SenseQueue

TOKEN = "shared-local-token"


@pytest.fixture(autouse=True)
def home(tmp_path_factory, monkeypatch):
    """A home of its own, so no test writes into the state of the computer it runs on."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    # Context is never asked for the model boxes of the computer running the tests.
    monkeypatch.setattr("senses.checks.traffic.installed_on_boxes", lambda: None)
    # Nor is the kernel for the connections of its programs.
    monkeypatch.setattr("senses.checks.senders.output", lambda argv: None)
    return home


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
