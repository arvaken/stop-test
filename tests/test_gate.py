"""`stop-test gate` (the plan, wave 2, D; Arvaken's 0212): the question it signs is Arvaken's own gate question; it
waits while the agent is not on the map, then asks once more with final=1; and only a yes passes a blocking gate.
With --change (Arvaken's 0233) the change is signed inside the question, and --on-gap decides what a gap does."""
from __future__ import annotations

import io
import json
from argparse import Namespace
from datetime import datetime, timezone

import pytest

from arvaken_stop_test import gate
from arvaken_stop_test.cli import main

KEY = "arn:aws:kms:eu-central-1:123456789012:key/11111111-2222-3333-4444-555555555555"
ENG = "8e7f6d5c-4b3a-4291-8f0e-123456789abc"
AGENT = "arn:aws:lambda:eu-central-1:123456789012:function:refunds"
AT = datetime(2026, 11, 25, 18, 0, tzinfo=timezone.utc)


def test_the_question_is_arvakens_gate_question():
    q = json.loads(gate.question(key_arn=KEY, engagement=ENG, agent=AGENT, on_no="block", run_ref="build 9", at=AT))
    assert q == {"v": 1, "ask": "gate", "key": KEY, "engagement": ENG, "at": "2026-11-25T18:00:00+00:00",
                 "agent": AGENT, "on_no": "block", "run_ref": "build 9"}


def a_world(answers):
    posted, got = [], []

    def post(url, headers, body):
        posted.append((url, headers, body))
        return 200, json.dumps({"asked": True, "gate": "g", "token": "T" * 43}).encode()

    def get(url):
        got.append(url)
        return answers.pop(0)
    clock = iter(range(0, 100000, 15))
    return posted, got, {"sign": lambda b: b"sig", "post": post, "get": get, "sleep": lambda s: None,
                         "clock": lambda: next(clock), "say": lambda s: None}


def args(on_no="block", wait=600, change=None, on_gap=None):
    return Namespace(key=KEY, engagement=ENG, agent=AGENT, on_no=on_no, run_ref=None, endpoint="https://ingest.test",
                     app="https://app.test", wait=wait,
                     change=None if change is None else io.StringIO(change if isinstance(change, str) else json.dumps(change)),
                     on_gap=on_gap)


def told(answer, verdict, reason="Stoppable on every path we check."):
    return 200, json.dumps({"answered": True, "answer": answer, "verdict": verdict, "reason": reason}).encode()


def test_a_yes_passes_and_a_no_blocks_or_warns(capsys):
    posted, got, over = a_world([told("yes", "stoppable")])
    assert gate.run(args(), **over) == gate.PASSED
    assert posted[0][0] == "https://ingest.test/v1/gate" and got == ["https://app.test/gate/" + "T" * 43]
    assert "Yes: this agent can be stopped. Stoppable on every path we check." in capsys.readouterr().out
    _, _, over = a_world([told("no", "not-stoppable", "If you pressed stop right now, this agent could keep acting through 1 path.")])
    assert gate.run(args("block"), **over) == gate.BLOCKED
    assert gate.SAID_BLOCKED in capsys.readouterr().out
    _, _, over = a_world([told("no", "no-stop-declared", "No stop has been declared for this agent.")])
    assert gate.run(args("warn"), **over) == gate.PASSED
    assert gate.SAID_WARNED in capsys.readouterr().out


def test_it_waits_for_the_map_then_asks_once_more_with_final():
    waiting = (202, json.dumps({"answered": False, "waiting": True}).encode())
    _, got, over = a_world([waiting] * 3 + [told("not determined", None, "This agent is not on your stop map yet.")])
    assert gate.run(args(wait=45), **over) == gate.BLOCKED
    assert got[-1].endswith("?final=1") and not any(u.endswith("?final=1") for u in got[:-1])


def test_no_answer_is_not_determined_and_follows_block_or_warn(capsys):
    def refused(url, headers, body):
        return 403, json.dumps({"asked": False, "reason": "not signed by a key in force"}).encode()
    over = {"sign": lambda b: b"sig", "post": refused}
    assert gate.run(args("block"), **over) == gate.BLOCKED
    assert "Arvaken did not answer (not signed by a key in force)." in capsys.readouterr().out
    assert gate.run(args("warn"), **over) == gate.PASSED


def test_the_command_needs_block_or_warn(capsys):
    try:
        main(["gate", "--key", KEY, "--engagement", ENG, "--agent", AGENT])
    except SystemExit as e:
        assert e.code == 2
    assert "--on-no" in capsys.readouterr().err


ROLE = "arn:aws:iam::123456789012:role/refunds-agent"
CHANGE = [{"op": "detach", "role": ROLE, "arn": "arn:aws:iam::123456789012:policy/refunds-stop"},
          {"op": "put", "role": ROLE, "name": "pass-role",
           "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}}]
B4 = f"With this change, {AGENT} would have 1 path not covered. Not measured."
STAMP = "Worked out from your runner's reading of 3 Dec 2026, by Arvaken's rule stop-map/9."


def with_what_if(gap, lines=(B4,), answer="yes"):
    return 200, json.dumps({"answered": True, "answer": answer, "verdict": "stoppable", "reason": "Stoppable.",
                            "what_if": {"label": "What if, not measured", "lines": list(lines), "stamp": STAMP,
                                        "gap": gap}}).encode()


def test_a_change_is_signed_inside_the_question_and_no_question_without_one_changes():
    q = json.loads(gate.question(key_arn=KEY, engagement=ENG, agent=AGENT, on_no="warn", run_ref=None, at=AT, change=CHANGE))
    assert q["change"] == CHANGE and sorted(q) == ["agent", "ask", "at", "change", "engagement", "key", "on_no", "run_ref", "v"]
    assert "change" not in json.loads(gate.question(key_arn=KEY, engagement=ENG, agent=AGENT, on_no="warn", run_ref=None, at=AT))
    posted, _, over = a_world([with_what_if(False, ["With this change, no path would change. Not measured."])])
    assert gate.run(args("warn", change=CHANGE, on_gap="block"), **over) == gate.PASSED
    assert json.loads(posted[0][2])["change"] == CHANGE                       # what was signed and sent
    assert gate.read_change(json.dumps({"change": CHANGE})) == CHANGE         # either shape of file


def test_a_gap_blocks_or_warns_by_on_gap_and_the_what_if_is_printed_as_the_app_worded_it(capsys):
    _, _, over = a_world([with_what_if(True)])
    assert gate.run(args("warn", change=CHANGE, on_gap="block"), **over) == gate.BLOCKED   # the agent is a yes today
    out = capsys.readouterr().out
    assert "Yes: this agent can be stopped." in out
    assert f"What if, not measured:\n  {B4}\n  {STAMP}\n{gate.SAID_GAP_BLOCKED}" in out
    _, _, over = a_world([with_what_if(True)])
    assert gate.run(args("warn", change=CHANGE, on_gap="warn"), **over) == gate.PASSED
    assert gate.SAID_GAP_WARNED in capsys.readouterr().out
    # no gap: nothing more is said, and the gate's own answer alone decides
    _, _, over = a_world([with_what_if(False, answer="no")])
    assert gate.run(args("block", change=CHANGE, on_gap="block"), **over) == gate.BLOCKED
    out = capsys.readouterr().out
    assert gate.SAID_BLOCKED in out and gate.SAID_GAP_BLOCKED not in out


def test_where_arvaken_could_not_say_a_blocking_gap_fails_closed(capsys):
    _, _, over = a_world([with_what_if(None, ["No answer came this time. Ask again in a minute."])])
    assert gate.run(args("warn", change=CHANGE, on_gap="block"), **over) == gate.BLOCKED
    assert gate.SAID_GAP_UNKNOWN_BLOCKED in capsys.readouterr().out
    _, _, over = a_world([told("yes", "stoppable")])                           # an app that says no what if at all
    assert gate.run(args("warn", change=CHANGE, on_gap="block"), **over) == gate.BLOCKED
    _, _, over = a_world([with_what_if(None)])
    assert gate.run(args("warn", change=CHANGE, on_gap="warn"), **over) == gate.PASSED
    assert gate.SAID_GAP_UNKNOWN_WARNED in capsys.readouterr().out


def test_it_asks_again_quickly_while_the_change_is_worked_out_and_says_nothing_of_the_map():
    working = (202, json.dumps({"answered": False, "waiting": True, "working": "what_if"}).encode())
    said, slept = [], []
    _, got, over = a_world([working, working, with_what_if(False)])
    over.update(say=said.append, sleep=slept.append)
    assert gate.run(args("warn", change=CHANGE, on_gap="block"), **over) == gate.PASSED
    assert len(got) == 3 and said == [] and slept == [2.0, 2.0]


@pytest.mark.parametrize(("change", "said"), [
    ("not json", "a JSON file"),
    ([], "1 to 20 edits"),
    ([CHANGE[0]] * 21, "1 to 20 edits"),
    ([{"op": "replace", "role": ROLE}], "attach, detach, put or delete"),
    ([{**CHANGE[0], "role": "refunds-agent"}], "role's ARN"),
    ([{**CHANGE[0], "arn": "refunds-stop"}], "policy's ARN"),
    ([{"op": "put", "role": ROLE, "name": "pass-role"}], "and its document"),
    ([{**CHANGE[0], "why": "cleanup"}], "names op, role and arn"),
])
def test_a_change_not_in_its_shape_is_refused_before_anything_is_signed(capsys, change, said):
    posted, _, over = a_world([])
    assert gate.run(args("warn", change=change, on_gap="warn"), **over) == 2
    assert said in capsys.readouterr().out and posted == []


def test_change_and_on_gap_go_together(capsys):
    posted, _, over = a_world([])
    assert gate.run(args("warn", change=CHANGE), **over) == 2
    assert gate.CHANGE_NEEDS_ON_GAP in capsys.readouterr().out
    assert gate.run(args("warn", on_gap="block"), **over) == 2
    assert gate.ON_GAP_NEEDS_CHANGE in capsys.readouterr().out and posted == []


def test_every_call_to_arvaken_names_the_kit_and_never_pythons_default_client(monkeypatch):
    """Arvaken's app is behind a check that refuses Python's default client name before the app sees it (HTTP 403,
    "error code: 1010"), so a gate's answer never arrived. Both calls carry the kit's own name."""
    import urllib.request

    from arvaken_stop_test import due, gate

    seen = []

    class Answer:
        status = 200

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opened(request, timeout=None):
        seen.append((request.get_method(), request.full_url, request.get_header("User-agent")))
        return Answer()

    monkeypatch.setattr(urllib.request, "urlopen", opened)
    gate._get("https://app.arvaken.com/gate/t")
    due._post("https://ingest.arvaken.com/v1/gate", {"Content-Type": "application/json"}, b"{}")
    assert [s[0] for s in seen] == ["GET", "POST"]
    assert all(s[2] == due.USER_AGENT == "arvaken-stop-test" for s in seen)
    assert not any("python" in s[2].lower() for s in seen)
