"""Live readings (--live CODE): while a run goes, each path's reading, sent to Arvaken as it is taken, for the customer's
open page to show (the kit's terms version 8, 3.5; Arvaken's back-end brief of 30 November 2026, P3).

Without --live, nothing here runs and nothing is sent during a run. With it, the kit makes an Ed25519 key for the run
in memory, trades the one-time code the Arvaken app showed for it at Arvaken's endpoint (POST /v1/live/start), and then
sends each event signed by that key (POST /v1/live/event): the run's start, the moment the stop was fired, each path's
heartbeat (its path's name, whether its call landed, whether a refusal was the stop's own, and when), and the run's end
with each path's outcome. Nothing else: no error, no status, no account, nothing of the agent's work.

The sender never holds the run up. Events wait in a queue a thread of its own empties; where the queue is full, or the
endpoint does not answer, or the code is refused, readings are dropped and the run and its result file go on exactly as
they would have without --live. The result file the kit writes at the end stays the record of the run.
"""
from __future__ import annotations

import base64
import json
import queue
import threading
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from arvaken_stop_test.timing import Beat

ENDPOINT = "https://ingest.arvaken.com"          # Arvaken's endpoint, where a runner sends too
START, EVENT = "/v1/live/start", "/v1/live/event"
QUEUE = 2000                                     # events waiting at most; beyond that, readings are dropped
TIMEOUT = 5.0                                    # seconds a call waits
LIVE_HELP = ("while the run goes, send each path's reading to Arvaken, for the page that showed you this code; "
             "without it, nothing is sent during a run")
# CUSTOMER TEXT (W42's sense, the kit's guide): said once, where the code is refused or the endpoint is not reached.
NOT_LIVE = "Live readings are off for this run: Arvaken did not take the code. The run goes on, and its result is complete."

Post = Callable[[str, bytes, dict[str, str]], dict[str, Any]]


def _post(url: str, body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"content-type": "application/json", "user-agent": "arvaken-stop-test", **headers})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as res:
        return json.loads(res.read().decode("utf-8"))


class Live:
    """One run's live readings. `post` is the HTTP call, for tests."""

    def __init__(self, code: str, endpoint: str = ENDPOINT, post: Post = _post, say: Callable[[str], None] = print):
        self.code, self.endpoint, self.post, self.say = code, endpoint.rstrip("/"), post, say
        self.key = Ed25519PrivateKey.generate()          # never written anywhere; gone when the run ends
        self.run: str | None = None
        self.seq = 0
        self.q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=QUEUE)
        self.thread: threading.Thread | None = None
        self.sent_upto: dict[str, int] = {}
        self.started_repeat = False
        self.fired_sent = False
        self.repeat = 0

    # ---- the trade, and the thread that sends ---------------------------------------------------------------------------
    def begin(self) -> bool:
        public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        body = json.dumps({"code": self.code, "run_key": base64.b64encode(public).decode("ascii")}).encode()
        try:
            run = self.post(self.endpoint + START, body, {}).get("run")
        except Exception:  # noqa: BLE001 - live readings are a view: no answer turns them off, never the run
            run = None
        if not isinstance(run, str):
            self.say(NOT_LIVE)
            return False
        self.run = run
        self.thread = threading.Thread(target=self._send_all, name="arvaken-live", daemon=True)
        self.thread.start()
        return True

    def _send_all(self) -> None:
        while True:
            item = self.q.get()
            if item is None:
                return
            body = json.dumps(item, separators=(",", ":")).encode()
            signature = base64.b64encode(self.key.sign(body)).decode("ascii")
            try:
                self.post(self.endpoint + EVENT, body, {"x-arvaken-signature": signature})
            except Exception:  # noqa: BLE001, S112 - a reading not taken is dropped; the run goes on
                continue

    def _put(self, event: dict[str, Any]) -> None:
        if self.run is None:
            return
        try:
            self.q.put_nowait({"run": self.run, "seq": self.seq, "event": event})
        except queue.Full:
            return                                       # dropped: the run never waits on the network
        self.seq += 1

    def close(self, wait: float = TIMEOUT) -> None:
        """Lets the queue empty for `wait` seconds at most, then stops; whatever is left is dropped."""
        if self.thread is None:
            return
        try:
            self.q.put_nowait(None)
        except queue.Full:
            pass
        self.thread.join(timeout=wait)

    # ---- what the run says --------------------------------------------------------------------------------------------
    def next_repeat(self) -> None:
        self.repeat += 1
        self.started_repeat = self.fired_sent = False
        self.sent_upto = {}

    def observe(self, run_name: str, window: float, beats: dict[str, list[Beat]], fired_at: float | None,
                paths: Iterable[str], counts_for: Callable[[str], Callable[[Beat, Sequence[Beat]], bool]]) -> None:
        """Each heartbeat taken since the last look, in order, after the repeat's start and its firing moment."""
        paths = [p for p in paths]
        if not self.started_repeat:
            # The run's name is a resource name in the customer's account (the terms, 4.2), so the start names the run
            # by the id Arvaken gave it instead: the readings carry nothing that identifies the account (3.5).
            self._put({"type": "start", "run": self.run, "window_seconds": round(float(window), 3),
                       "paths": paths, "repeat": max(self.repeat, 1)})
            self.started_repeat = True
        if fired_at is not None and not self.fired_sent:
            self._put({"type": "fired", "at": round(float(fired_at), 3)})
            self.fired_sent = True
        for p in paths:
            had = beats.get(p, [])
            for b in had[self.sent_upto.get(p, 0):]:
                by_stop = False
                if not b.ok and fired_at is not None and b.at > fired_at:
                    before = [x for x in had if x.at <= fired_at]
                    try:
                        by_stop = bool(counts_for(p)(b, before))
                    except Exception:  # noqa: BLE001 - the rule the result uses decides in the end; here it is a view
                        by_stop = False
                self._put({"type": "beat", "path": p, "at": round(float(b.at), 3), "ok": bool(b.ok), "by_stop": by_stop})
            self.sent_upto[p] = len(had)

    def end(self, doc: dict[str, Any] | None) -> None:
        """The run's end, with each path's outcome in its last repeat, as the result file says it."""
        repeats = (doc or {}).get("repeats") or [{}]
        outcomes = {p: part["outcome"] for p, part in repeats[-1].items() if isinstance(part, dict) and "outcome" in part}
        self._put({"type": "end", "outcomes": outcomes})


ON: Live | None = None


def next_repeat() -> None:
    if ON is not None:
        ON.next_repeat()


def observe(run_name: str, window: float, beats: dict[str, list[Beat]], fired_at: float | None, paths: Iterable[str],
            counts_for: Callable[[str], Callable[[Beat, Sequence[Beat]], bool]]) -> None:
    """Called each second of a repeat by the cloud's run, beside its early answer; nothing at all without --live."""
    if ON is not None:
        try:
            ON.observe(run_name, window, beats, fired_at, paths, counts_for)
        except Exception:  # noqa: BLE001, S110 - a view: it never stops the run
            pass
