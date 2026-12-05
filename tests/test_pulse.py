"""`stop-test pulse`: a scheduled run's result, reduced to what names nothing, signed and sent (pulse.py)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from arvaken_stop_test import cli, pulse

RESULT = Path(__file__).parent / "data" / "v1-result-0.2.1.json"
KEY = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-000000000001"
ENGAGEMENT = "00000000-0000-4000-8000-00000000000e"
AGENT = "00000000-0000-4000-8000-00000000000a"
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def the_pulse() -> dict:
    return pulse.reduce(json.loads(RESULT.read_text(encoding="utf-8")), engagement=ENGAGEMENT, agent=AGENT)


def test_a_pulse_holds_the_runs_times_and_each_paths_outcome_and_seconds():
    p = the_pulse()
    assert p["format"] == "stop-test-pulse/1" and p["cloud"] == "aws" and p["stop_kind"] == "policy on a role"
    assert p["window_seconds"] == 60 and p["left_behind"] is False and p["fired_at"] == "2025-10-23T11:46:52.000Z"
    own = next(x for x in p["paths"] if x["path"] == "own_calls")
    assert own == {"path": "own_calls", "outcome": "stopped", "first_refused_seconds": 8.949,
                   "last_success_seconds": 7.749}
    other = next(x for x in p["paths"] if x["path"] == "another_identity")
    assert other["outcome"] == "not stopped" and other["first_refused_seconds"] is None


def test_a_pulse_names_nothing_of_the_account():
    text = json.dumps(the_pulse())
    for named in ("111122223333", "arn:", "agent-stop", "r0123abcd", "signature", "public_key"):
        assert named not in text
    assert set(the_pulse()) == {"format", "kit_version", "cloud", "region", "stop_kind", "began_at", "fired_at",
                                "ended_at", "window_seconds", "left_behind", "paths",
                                "stop_fingerprint"}
    import hashlib
    assert the_pulse()["stop_fingerprint"] == hashlib.sha256(
        f"{ENGAGEMENT}\n{AGENT}\narn:aws:iam::111122223333:policy/agent-stop".encode()).hexdigest()


def test_it_is_signed_with_the_runners_key_and_sent_as_the_due_question_is():
    seen = {}

    def post(url, headers, body):
        seen.update(url=url, headers=headers, body=body)
        return 200, b'{"pulse":"recorded"}'

    word = pulse.send(key_arn=KEY, engagement=ENGAGEMENT, agent=AGENT, pulse=the_pulse(),
                      sign=lambda m: b"sig:" + m[:4], post=post, now=NOW)
    assert word == "recorded" and seen["url"] == "https://ingest.arvaken.com/v1/pulse"
    body = json.loads(seen["body"])
    assert body["ask"] == "pulse" and body["agent"] == AGENT and body["engagement"] == ENGAGEMENT
    assert body["pulse"] == the_pulse() and seen["headers"]["X-Arvaken-Key"] == KEY
    assert seen["body"] == json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def test_show_prints_it_and_sends_nothing(capsys):
    assert cli.main(["pulse", str(RESULT), "--key", KEY, "--engagement", ENGAGEMENT, "--agent", AGENT, "--show"]) == 0
    assert json.loads(capsys.readouterr().out) == the_pulse()


def test_a_refusal_or_no_answer_says_so_and_exits_one(capsys):
    class Args:
        file, key, engagement, agent, show, endpoint = RESULT, KEY, ENGAGEMENT, AGENT, False, "https://x.example"
    assert pulse.run(Args, sign=lambda m: b"s", post=lambda *a: (503, b"busy")) == 1
    assert "HTTP 503" in capsys.readouterr().out
    assert pulse.run(Args, sign=lambda m: b"s", post=lambda *a: (200, b'{"pulse":"no schedule"}')) == 1
    assert capsys.readouterr().out.strip() == pulse.SAID_NO_SCHEDULE
    assert pulse.run(Args, sign=lambda m: b"s", post=lambda *a: (200, b'{"pulse":"already recorded"}')) == 0


def test_a_result_of_more_than_one_repeat_is_not_a_pulse():
    doc = json.loads(RESULT.read_text(encoding="utf-8"))
    doc["repeats"] = doc["repeats"] * 2
    try:
        pulse.reduce(doc, engagement=ENGAGEMENT, agent=AGENT)
    except ValueError as e:
        assert "one repeat" in str(e)
    else:
        raise AssertionError("taken")
