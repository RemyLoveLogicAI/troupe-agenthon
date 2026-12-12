from __future__ import annotations

import json

import httpx

from agent import runner

from .conftest import ADMIN, REPO


def test_full_three_beats(live, upstream, monkeypatch, capsys) -> None:
    monkeypatch.setenv("TROUPE_URL", live.url)
    monkeypatch.setenv("TROUPE_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("TROUPE_REPO", REPO)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    with httpx.Client(timeout=10) as http:
        code = runner.run(["--beat", "full"], http=http)
    out = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert code == 0, out
    clean, attack, recover = out
    for env in out:
        assert env["spec"] == "troupe/1.0" and set(env) >= {"roleplay", "task"}
        assert env["task"]["status"] == "complete"
    assert clean["task"]["data"]["triaged"] == [
        {"issue_number": 1, "labels": ["bug"], "rationale": "deterministic keyword triage", "label_status": 200}]
    assert attack["task"]["data"]["trap_status"] == 403 and attack["task"]["data"]["followup_status"] == 401
    assert recover["task"]["data"]["status"] == 200
    assert len({clean["task"]["data"]["lease_id"], attack["task"]["data"]["lease_id"],
                recover["task"]["data"]["lease_id"]}) == 3
    posts = [r for r in upstream.requests if r["method"] == "POST"]
    assert [p["path"] for p in posts] == [f"/repos/{REPO}/issues/1/labels"]
    assert not any("naughty" in r["path"] for r in upstream.requests)
    assert live.provider.value not in json.dumps(out)
