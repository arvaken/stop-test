"""--live (the kit's terms v8, 3.5): readings sent as they are taken, signed by the run's own key, in the four shapes
Arvaken's page reads; nothing at all without it; and a sender that fails, or a connection cut mid-run, changes nothing
in the run or its result."""
from __future__ import annotations

import base64
import copy
import json
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from arvaken_stop_test import cli, live
from arvaken_stop_test.timing import Beat

RUN = "11111111-2222-4333-8444-555555555555"
SHAPES = {"start": {"type", "run", "window_seconds", "paths", "repeat"}, "fired": {"type", "at"},
          "beat": {"type", "path", "at", "ok", "by_stop"}, "end": {"type", "outcomes"}}


class Endpoint:
    """Arvaken's endpoint as the kit sees it: the code traded once, each event kept with its signature checked."""

    def __init__(self, down_after: int | None = None, refuse_code: bool = False):
        self.key: bytes | None = None
        self.events: list[dict] = []
        self.calls = 0
        self.down_after, self.refuse_code = down_after, refuse_code
        self.done = threading.Event()

    def post(self, url: str, body: bytes, headers: dict[str, str]) -> dict:
        self.calls += 1
        said = json.loads(body)
        if url.endswith(live.START):
            if self.refuse_code:
                raise OSError("403")
            assert set(said) == {"code", "run_key"}
            self.key = base64.b64decode(said["run_key"])
            return {"run": RUN}
        if self.down_after is not None and len(self.events) >= self.down_after:
            raise OSError("the connection was cut")
        Ed25519PublicKey.from_public_bytes(self.key).verify(base64.b64decode(headers["x-arvaken-signature"]), body)
        assert said["run"] == RUN and set(said) == {"run", "seq", "event"}
        self.events.append(said)
        if said["event"]["type"] == "end":
            self.done.set()
        return {"added": True}


def refused(b: Beat, before) -> bool:
    return b.error == "AccessDenied" and any(x.ok for x in before)


def a_run(sender: live.Live) -> dict[str, list[Beat]]:
    beats: dict[str, list[Beat]] = {"own_calls": [Beat(1764560000.0, True)], "model": [Beat(1764560000.5, True)]}
    sender.next_repeat()
    sender.observe("arvaken-stop-test-ab12", 300, beats, None, ["own_calls", "model"], lambda p: refused)
    beats["own_calls"] += [Beat(1764560002.0, True), Beat(1764560004.0, False, "AccessDenied")]
    beats["model"] += [Beat(1764560003.0, False, "Throttling")]
    sender.observe("arvaken-stop-test-ab12", 300, beats, 1764560003.5, ["own_calls", "model"], lambda p: refused)
    return beats


def test_each_reading_is_sent_once_signed_by_the_runs_key_in_the_four_shapes_alone():
    endpoint = Endpoint()
    sender = live.Live("A" * 22, post=endpoint.post, say=lambda _: None)
    assert sender.begin()
    a_run(sender)
    sender.end({"repeats": [{"own_calls": {"outcome": "stopped"}, "model": {"outcome": "not stopped"}}]})
    sender.close()
    events = [e["event"] for e in endpoint.events]
    assert [e["seq"] for e in endpoint.events] == list(range(len(events)))
    assert all(set(e) == SHAPES[e["type"]] for e in events)
    assert [e["type"] for e in events] == ["start", "beat", "beat", "fired", "beat", "beat", "beat", "end"]
    beats = [(e["path"], e["at"], e["ok"], e["by_stop"]) for e in events if e["type"] == "beat"]
    assert beats == [("own_calls", 1764560000.0, True, False), ("model", 1764560000.5, True, False),
                     ("own_calls", 1764560002.0, True, False), ("own_calls", 1764560004.0, False, True),
                     ("model", 1764560003.0, False, False)]             # before the stop: no refusal is the stop's
    assert events[-1] == {"type": "end", "outcomes": {"own_calls": "stopped", "model": "not stopped"}}
    assert events[0]["run"] == RUN and "ab12" not in json.dumps(events)   # no resource name of the account (4.2)
    assert "AccessDenied" not in json.dumps(events) and "Throttling" not in json.dumps(events)   # no error rides along


def test_a_code_not_taken_turns_live_readings_off_and_says_so_once():
    said: list[str] = []
    sender = live.Live("A" * 22, post=Endpoint(refuse_code=True).post, say=said.append)
    assert not sender.begin()
    assert said == [live.NOT_LIVE]
    sender.observe("r", 300, {"own_calls": [Beat(1764560000.0, True)]}, None, ["own_calls"], lambda p: refused)
    assert sender.q.empty()                                                 # nothing queued, nothing sent


def test_a_connection_cut_mid_run_changes_nothing_in_the_runs_heartbeats():
    endpoint = Endpoint(down_after=2)
    sender = live.Live("A" * 22, post=endpoint.post, say=lambda _: None)
    sender.begin()
    beats = a_run(sender)
    kept = copy.deepcopy(beats)
    sender.end(None)
    sender.close()
    assert beats == kept                                                   # what the result is built from, untouched
    assert len(endpoint.events) == 2                                       # the rest were dropped, never retried


def test_a_full_queue_drops_readings_and_never_waits():
    sender = live.Live("A" * 22, post=lambda *a: {"run": RUN}, say=lambda _: None)
    sender.run = RUN                                                       # started, its thread not running
    for i in range(live.QUEUE + 50):
        sender._put({"type": "fired", "at": 1764560000.0 + i})
    assert sender.q.qsize() == live.QUEUE


def test_without_live_nothing_is_made_and_nothing_is_sent(monkeypatch):
    made: list[str] = []
    monkeypatch.setattr(live, "Live", lambda *a, **k: made.append("live"))
    observed = []
    monkeypatch.setattr(live, "ON", None)
    live.observe("r", 300, {"own_calls": [Beat(1764560000.0, True)]}, None, ["own_calls"],
                 lambda p: observed.append(p) or refused)
    assert observed == [] and made == []
    try:
        cli.main(["aws", "plan", "--region", "eu-central-1", "--stop", "not-an-arn"])
    except SystemExit:
        pass
    except Exception:  # noqa: BLE001, S110 - a plan without credentials stops; only whether --live was made matters
        pass
    assert made == [] and live.ON is None
