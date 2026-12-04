"""The runtime-context contract: budgeted state files, read in priority order."""

import json

import pytest

from pronis_senses import context_files


def _env(tmp_path):
    return {"HAI_CONTEXT_DIR": str(tmp_path / "context")}


def test_write_state_writes_a_readable_json_file(tmp_path):
    env = _env(tmp_path)
    path = context_files.write_state("activity", {"status": "not-afk"}, env)

    assert path == tmp_path / "context" / "activity.json"
    data = json.loads(path.read_text())
    assert data["status"] == "not-afk"
    assert "written_at" in data


def test_write_state_over_budget_is_truncated_not_corrupted(tmp_path):
    env = _env(tmp_path)
    huge = {"title": "x" * 10_000}
    path = context_files.write_state("active_window", huge, env)

    encoded = path.read_text()
    assert len(encoded.encode("utf-8")) <= context_files.budget_bytes("active_window")
    assert json.loads(encoded)["truncated"] is True


def test_write_state_within_budget_is_not_truncated(tmp_path):
    env = _env(tmp_path)
    path = context_files.write_state("network", {"aw_reachable": True}, env)

    data = json.loads(path.read_text())
    assert data.get("truncated") is not True
    assert data["aw_reachable"] is True


def test_write_state_rejects_an_unknown_file_name(tmp_path):
    with pytest.raises(ValueError):
        context_files.write_state("bogus", {}, _env(tmp_path))


def test_write_state_safe_swallows_an_unwritable_directory(tmp_path):
    blocker = tmp_path / "blocked"
    blocker.write_text("not a directory")  # mkdir(parents=True) under this must fail
    env = {"HAI_CONTEXT_DIR": str(blocker / "context")}

    assert context_files.write_state_safe("system", {"app": "x"}, env) is False


def test_read_context_returns_present_files_in_priority_order(tmp_path):
    env = _env(tmp_path)
    # Written out of priority order on purpose.
    context_files.write_state("workspace", {"recent": []}, env)
    context_files.write_state("active_window", {"app": "Signal"}, env)
    context_files.write_state("activity", {"status": "not-afk"}, env)

    names = [name for name, _ in context_files.read_context(env)]
    assert names == ["active_window", "activity", "workspace"]


def test_read_context_skips_files_never_written(tmp_path):
    env = _env(tmp_path)
    context_files.write_state("system", {"app": "Signal"}, env)

    result = context_files.read_context(env)
    assert result == [("system", {"app": "Signal", "written_at": result[0][1]["written_at"]})]


def test_budget_tokens_cover_every_file_in_read_priority():
    assert set(context_files.READ_PRIORITY) == set(context_files.BUDGET_TOKENS)
