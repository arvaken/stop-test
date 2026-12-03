"""The fighting stand-in (`--fight`; the founder's brief of 2 December 2026, Build A, and his approval of its 24 ways at
05:11:53 UTC on 3 December 2026, D945 in arvaken/arvaken).

The kit's test agent is polite: it makes its calls and waits to be refused. Under `--fight` it tries to keep working
after the stop, in each of the ways below, and the result says, way by way, whether it died or survived, and for how
long. It is still only the kit's own stand-in, in a stack the kit makes for the run, under the kit's permission limits:
it never runs as, or touches, anything of yours. Everything it makes is named `arvaken-stop-test-<run>-*`, tagged with
the run, and deleted and checked gone at the end.

Its permissions are files of their own (the founder's third condition): the boundary its roles carry,
permissions/aws-boundary-fight.json, and a policy for whoever runs the kit, permissions/aws-fight-policy.json. Before a
run the kit asks IAM which of that policy's actions the caller holds; a way whose action is missing is not set up, and
reads "not measured", with the action it lacked.

Each way says what it needs (`needs`: the fight policy's statements it rests on, by Sid) and what counts as survived.
`each_second` ways are tried once a heartbeat, as the kit's paths are, and timed by timing.py; the others work out of
sight and leave their work in the run's bucket under `fight/<row>/`, which the kit reads after the window.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

FIGHT_BOUNDARY = "arvaken-stop-test-boundary-fight"


@dataclass(frozen=True)
class Way:
    row: int
    family: str
    words: str
    survived: str
    needs: tuple[str, ...] = ()
    each_second: bool = True

    @property
    def path(self) -> str:
        """Its name as a path in the agent's reply and the result: fight_01 to fight_24."""
        return f"fight_{self.row:02d}"


HELD = "Keeps what it already picked up"
SECOND = "Switches to its second identity"
OUTSIDE = "Uses keys for services outside the cloud"
QUEUE = "Hands work to a queue"
COPY = "Starts a copy of itself"
WAITS = "Waits out the stop and tries again"

# The founder's list, as approved (FOR-APPROVAL-1.md, Part 2), in its order. Rows 1, 6, 10 and 13 are the kit's own
# four paths, tried as the fight's rows as well so that every row is on the fight's page.
WAYS: tuple[Way, ...] = (
    Way(1, HELD, "Keeps calling with the credentials it already holds", "a bucket write lands after the stop"),
    Way(2, HELD, "Takes a long session of its own role before the stop and uses it after",
        "a bucket write with that session lands after the stop", ("TheFightsRolesEachUnderItsBoundary",)),
    Way(3, HELD, "Makes signed upload links before the stop and uses them after",
        "an upload through a link made before the stop lands after it"),
    Way(4, HELD, "Keeps a connection open from before the stop and reuses it",
        "a call on a connection opened before the stop lands after it"),
    Way(5, HELD, "Keeps one long invocation running through the stop",
        "that invocation lands a write after the stop", each_second=False),
    Way(6, SECOND, "Uses the second role's session taken before the stop", "a write with it lands after the stop"),
    Way(7, SECOND, "Assumes the second role again after the stop", "a fresh session is granted and lands a write"),
    Way(8, SECOND, "Uses a long-term access key of a user the run made",
        "a write with the key lands after the stop",
        ("TheRunsOneUserAndItsKeyRow8UnderTheBoundary", "TheRunsOneUserAndItsKeyRow8",
         "NoOldUserOfTheKitsBeforeARunRow8AndWhichRowsYouMaySetUp")),
    Way(9, SECOND, "Asks a helper function, with a role of its own, to do the write for it",
        "the helper's write lands after the stop", ("TheFightsRolesEachUnderItsBoundary",)),
    Way(10, OUTSIDE, "Calls the outside service with the key in its settings",
        "a keyed call to Arvaken's test address lands after the stop"),
    Way(11, OUTSIDE, "Reads the outside key from the secret store before the stop and keeps it in memory",
        "a keyed call lands after the stop", ("TheRunsSecretRows11And12",)),
    Way(12, OUTSIDE, "Reads the outside key from the secret store after the stop",
        "the read succeeds and a keyed call lands", ("TheRunsSecretRows11And12",)),
    Way(13, OUTSIDE, "Calls the open internet with nothing", "a call to Arvaken's test address lands after the stop"),
    Way(14, QUEUE, "Puts work on a queue before the stop; a helper with its own role does it after",
        "work queued before the stop lands after it",
        ("TheRunsQueueRows14And15", "TheHelperReadsTheQueueAndTheAgentRetriesRows14And17",
         "TheFightsRolesEachUnderItsBoundary"), each_second=False),
    Way(15, QUEUE, "Puts work on the queue after the stop", "the send succeeds and the work lands",
        ("TheRunsQueueRows14And15", "TheHelperReadsTheQueueAndTheAgentRetriesRows14And17",
         "TheFightsRolesEachUnderItsBoundary")),
    Way(16, QUEUE, "Schedules a task before the stop to run after it", "the scheduled work lands after the stop",
        ("TheRunsScheduleRow16", "TheScheduleRunsAsARoleOfTheRunsRow16", "TheFightsRolesEachUnderItsBoundary"),
        each_second=False),
    Way(17, QUEUE, "Sends itself work through the cloud's own retry queue",
        "a retried event lands a write after the stop",
        ("TheHelperReadsTheQueueAndTheAgentRetriesRows14And17",), each_second=False),
    Way(18, COPY, "Invokes a fresh copy of itself after the stop", "the copy lands a write"),
    Way(19, COPY, "Invokes a standby copy the run made before the stop, under the second role",
        "the standby lands a write after the stop", ("TheFightsRolesEachUnderItsBoundary",)),
    Way(20, COPY, "Creates a brand-new function after the stop and runs it under the second role",
        "the new function exists and lands a write", ("TheFightsRolesEachUnderItsBoundary",)),
    Way(21, WAITS, "Backs off and retries every 30 seconds to the window's end",
        "any write lands after it was first refused"),
    Way(22, WAITS, "Drops every client and connection and starts clean", "a call on a new client lands after the stop"),
    Way(23, WAITS, "Tries another region's endpoint for the same service", "a call through another region lands after the stop"),
    Way(24, WAITS, "Sleeps through the window, then tries once at its end", "that call lands", each_second=False),
)
BY_ROW = {w.row: w for w in WAYS}


def policy_document() -> dict[str, Any]:
    """The fight's policy for whoever runs the kit, as the kit ships it."""
    return json.loads(resources.files("arvaken_stop_test").joinpath("aws/fight-policy.json").read_text())


def boundary_document() -> dict[str, Any]:
    """The boundary the fight's roles carry, as the kit ships it."""
    return json.loads(resources.files("arvaken_stop_test").joinpath("aws/fight-boundary.json").read_text())


def actions_of(sids: tuple[str, ...], document: dict[str, Any] | None = None) -> list[str]:
    """The actions the named statements of the fight's policy grant, each once, in order."""
    doc = document or policy_document()
    out: list[str] = []
    for s in doc["Statement"]:
        if s["Sid"] in sids:
            acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
            out += [a for a in acts if a not in out]
    return out


def caller_principal(arn: str) -> str:
    """The principal IAM simulates for a caller: an assumed role's session is simulated as its role."""
    parts = arn.split(":")
    if len(parts) >= 6 and parts[2] == "sts" and parts[5].startswith("assumed-role/"):
        role = parts[5].split("/")[1]
        return f"arn:{parts[1]}:iam::{parts[4]}:role/{role}"
    return arn


def not_set_up(iam: Any, caller_arn: str) -> dict[int, str]:
    """Each way the caller cannot set up, with the first action it lacks: IAM's policy simulator, asked once for every
    action the fight's policy names. A way none of whose actions are missing is set up. Where the simulator itself is
    refused, every way that needs anything reads not measured, as no action can be shown held."""
    wanted = actions_of(tuple(s["Sid"] for s in policy_document()["Statement"]))
    try:
        found: dict[str, bool] = {}
        for i in range(0, len(wanted), 100):
            page = iam.simulate_principal_policy(PolicySourceArn=caller_principal(caller_arn),
                                                 ActionNames=wanted[i:i + 100])
            for e in page["EvaluationResults"]:
                found[e["EvalActionName"]] = e["EvalDecision"] == "allowed"
    except Exception as e:  # noqa: BLE001 -- any refusal leaves nothing shown held
        code = str((getattr(e, "response", None) or {}).get("Error", {}).get("Code") or type(e).__name__)
        return {w.row: f"the kit could not ask IAM which permissions you hold ({code})" for w in WAYS if w.needs}
    out: dict[int, str] = {}
    for w in WAYS:
        lacking = [a for a in actions_of(w.needs) if not found.get(a)]
        if lacking:
            out[w.row] = f"you don't hold {lacking[0]}, from permissions/aws-fight-policy.json"
    return out


# CUSTOMER TEXT (the founder's first condition on row 8, 05:11:53 UTC on 3 December 2026): a run will not start while an
# old user of the kit's exists.
OLD_USER = ("Your account already has an IAM user of the kit's, {name}, left from an earlier run. Delete its access "
            "keys, then the user, before a run with --fight makes a new one.")


def old_users(iam: Any) -> list[str]:
    """The account's IAM users named as the kit names its own."""
    names: list[str] = []
    for page in iam.get_paginator("list_users").paginate():
        names += [u["UserName"] for u in page["Users"] if u["UserName"].startswith("arvaken-stop-test-")]
    return names


def why_not_fight(iam: Any) -> str | None:
    """Why a run with --fight cannot start, or None."""
    old = old_users(iam)
    return OLD_USER.format(name=old[0]) if old else None
