"""`stop-test gate`: before your pipeline puts an agent live, ask Arvaken whether it can be stopped (the plan, wave 2,
D; Arvaken's 0212). Run it in your release pipeline, after the agent is deployed and before it takes real work:

    stop-test gate --key <your runner's KMS key ARN> --engagement <id> --agent <the agent's ARN> --on-no block

It asks one question, signed in your account with your runner's KMS key (kms:Sign, ECDSA_SHA_256), the same key your
scheduled repeat signs with. Nothing else of your account is read, and nothing is sent but the question. Arvaken
records the question and hands back a one-use token; the gate reads its answer from your Arvaken app with that token.
The answer is the agent's own card on your stop map: yes where it reads Stoppable, no where it reads Not stoppable or No
stop declared, not determined where it reads Not determined. While the agent is not on your stop map yet, the gate
waits for your runner to read it, up to --wait seconds, and then answers not determined.

With --on-no block, anything but yes fails the step (exit 1). With --on-no warn, the gate prints the answer and lets the
step pass (exit 0). If Arvaken does not answer at all, that is not determined too. Each gate is kept in your audit trail.

Before you change a role's policies, the gate can also say what the change would do (Arvaken's 0233):

    stop-test gate ... --change change.json --on-gap block

The file lists the change as one to twenty edits, each to one role: attach or detach a managed policy, put or delete a
policy written on the role. It is sent inside the signed question, and it is the one thing more that leaves your
account. Arvaken works out, from your runner's newest reading, what the change would do to the paths of every agent
that runs as those roles, and answers beside the gate's own answer: a what if, not a measurement. Arvaken keeps the
change and that answer for no longer than an hour, and neither is in your audit trail. With --on-gap block, the step
fails if the change would leave a path of any of those agents not covered, or if Arvaken could not say. With --on-gap
warn, the gate prints it and passes.
"""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Callable

from arvaken_stop_test.due import DUE_ENDPOINT, KEY_ARN, USER_AGENT, kms_signer, _post

GATE_PATH = "/v1/gate"
APP = "https://app.arvaken.com"
PASSED, BLOCKED = 0, 1
AGENT = re.compile(r"[^\s\x00-\x1f\x7f]{1,2048}")
RUN_REF = re.compile(r"[^\x00-\x1f\x7f]{1,200}")

# CUSTOMER TEXT, approved as written by the founder's click at 18:24:52 UTC on 25 November 2026
# (the plan, wave 2, D; D-GATE-WORDING.md): what `stop-test gate` prints,
# and its help.
GATE_HELP = "before an agent goes live: ask Arvaken whether it can be stopped (exit 1 to block it, with --on-no block)"
SAID_YES = "Yes: this agent can be stopped. {reason}"
SAID_NO = "No: this agent can't be stopped right now. {reason}"
SAID_NOT_DETERMINED = "Not determined: {reason}"
SAID_NO_ANSWER = "Arvaken did not answer ({why})."
SAID_BLOCKED = "The gate blocks this step (--on-no block). See the agent's card in your Arvaken app."
SAID_WARNED = "The gate lets this step pass (--on-no warn). See the agent's card in your Arvaken app."
SAID_WAITING = "This agent is not on your stop map yet. Waiting for your runner to read it..."

# CUSTOMER TEXT, approved as written by the founder's "approve gate word" at 19:14:30 UTC on 3 December 2026
# (P1-GATE-FOR-APPROVAL.md; Arvaken's 0233; D950): the help of
# --change and --on-gap, and what the gate prints of a change. The what if's own lines come from the app, in the words
# approved there.
CHANGE_HELP = ("a file of the change you are about to make to a role's policies: the gate also says what it would do "
               "to your agents' paths. A what if, not a measurement")
ON_GAP_HELP = ("with --change. block: fail this step if the change would leave a path not covered, or if Arvaken "
               "could not say; warn: say so, and pass")
CHANGE_NEEDS_ON_GAP = "--change needs --on-gap block or --on-gap warn."
ON_GAP_NEEDS_CHANGE = "--on-gap goes with --change."
SAID_GAP_BLOCKED = "The gate blocks this step (--on-gap block): this change would leave a path not covered."
SAID_GAP_UNKNOWN_BLOCKED = "The gate blocks this step (--on-gap block): Arvaken could not say what this change would do."
SAID_GAP_WARNED = "The gate lets this step pass (--on-gap warn): this change would leave a path not covered."
SAID_GAP_UNKNOWN_WARNED = "The gate lets this step pass (--on-gap warn): Arvaken could not say what this change would do."

# A change's shape, as Arvaken's endpoint reads it (envelope.read_change): refused here first, before anything is signed.
MAX_EDITS = 20
MAX_CHANGE_BYTES = 50000
OPS = {"attach": "arn", "detach": "arn", "put": "name", "delete": "name"}
ROLE = re.compile(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,576}")
POLICY_ARN = re.compile(r"arn:aws[a-z-]*:iam::(?:[0-9]{12}|aws):policy/[\w+=,.@/-]{1,640}")
POLICY_NAME = re.compile(r"[\w+=,.@-]{1,128}")


def read_change(text: str) -> list[dict]:
    """The change in a --change file: a JSON list of edits, or {"change": [...]}. Raises ValueError with what is wrong."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError("--change is a JSON file: a list of edits") from None
    if isinstance(doc, dict) and set(doc) == {"change"}:
        doc = doc["change"]
    if not isinstance(doc, list) or not 1 <= len(doc) <= MAX_EDITS:
        raise ValueError(f"--change lists 1 to {MAX_EDITS} edits")
    out = []
    for e in doc:
        if not isinstance(e, dict) or e.get("op") not in OPS:
            raise ValueError("each edit has an op: attach, detach, put or delete")
        op, named = e["op"], OPS[e["op"]]
        with_document = op in ("attach", "put")
        allowed = {"op", "role", named} | ({"document"} if with_document else set())
        if not set(e) <= allowed or "role" not in e or named not in e or (op == "put" and "document" not in e):
            raise ValueError(f"an edit, {op}, names op, role and {named}" + (", and its document" if with_document else ""))
        if not (isinstance(e["role"], str) and ROLE.fullmatch(e["role"])):
            raise ValueError("an edit's role is the role's ARN")
        if not (isinstance(e[named], str) and (POLICY_ARN if named == "arn" else POLICY_NAME).fullmatch(e[named])):
            raise ValueError(f"an edit's {named} is the policy's {'ARN' if named == 'arn' else 'name'}")
        if "document" in e and not isinstance(e["document"], dict):
            raise ValueError("an edit's document is a policy document")
        out.append({k: e[k] for k in ("op", "role", named, "document") if k in e})
    if len(json.dumps(out, sort_keys=True, separators=(",", ":")).encode()) > MAX_CHANGE_BYTES:
        raise ValueError(f"--change is at most {MAX_CHANGE_BYTES} bytes")
    return out


def question(*, key_arn: str, engagement: str, agent: str, on_no: str, run_ref: str | None, at: datetime,
             change: list[dict] | None = None) -> bytes:
    """The bytes signed: version 1's question, asking "gate" (Arvaken's envelope.make_gate_question); with a change,
    that too (0233)."""
    body = {"v": 1, "ask": "gate", "key": key_arn, "engagement": str(uuid.UUID(engagement)),
            "at": at.astimezone(timezone.utc).isoformat(), "agent": agent, "on_no": on_no, "run_ref": run_ref}
    if change is not None:
        body["change"] = change
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _get(url: str) -> tuple[int, bytes]:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
        with urllib.request.urlopen(request, timeout=30) as r:  # noqa: S310
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _json(raw: bytes) -> dict:
    try:
        said = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return said if isinstance(said, dict) else {}


def ask(*, key_arn: str, engagement: str, agent: str, on_no: str, run_ref: str | None, endpoint: str = DUE_ENDPOINT,
        sign: Callable[[bytes], bytes] | None = None, post: Callable[[str, dict, bytes], tuple[int, bytes]] | None = None,
        now: datetime | None = None, change: list[dict] | None = None) -> str:
    """The gate's one-use token. Raises RuntimeError with the reason when Arvaken gives none."""
    if not KEY_ARN.fullmatch(key_arn):
        raise ValueError("--key is your runner's KMS key ARN: arn:aws:kms:<region>:<account>:key/<id>")
    if not AGENT.fullmatch(agent):
        raise ValueError("--agent is the agent's identifier as its cloud gives it, such as its ARN")
    if run_ref is not None and not RUN_REF.fullmatch(run_ref):
        raise ValueError("--run-ref is one line of at most 200 characters")
    body = question(key_arn=key_arn, engagement=engagement, agent=agent, on_no=on_no, run_ref=run_ref,
                    at=now or datetime.now(timezone.utc), change=change)
    signature = (sign or kms_signer(key_arn))(body)
    headers = {"X-Arvaken-Key": key_arn, "X-Arvaken-Signature": base64.b64encode(signature).decode(),
               "Content-Type": "application/json", "Content-Length": str(len(body))}
    status, raw = (post or _post)(endpoint.rstrip("/") + GATE_PATH, headers, body)
    said = _json(raw)
    if status != 200 or said.get("asked") is not True or not isinstance(said.get("token"), str):
        reason = said.get("reason")
        raise RuntimeError(reason if isinstance(reason, str) else f"HTTP {status}")
    return said["token"]


def answer(token: str, *, app: str = APP, wait: float = 600, every: float = 15,
           get: Callable[[str], tuple[int, bytes]] | None = None, sleep: Callable[[float], None] = time.sleep,
           clock: Callable[[], float] = time.monotonic, say: Callable[[str], None] = print) -> dict:
    """The gate's answer from the app: asked again while the agent is not on the map, up to `wait` seconds, and then
    once more with final=1, which records not determined. Raises RuntimeError when the app gives none."""
    get = get or _get
    url = f"{app.rstrip('/')}/gate/{token}"
    until, told = clock() + wait, False
    while True:
        last = clock() >= until
        status, raw = get(url + ("?final=1" if last else ""))
        said = _json(raw)
        if status == 200 and said.get("answered") is True:
            return said
        if status != 202 or last:
            reason = said.get("reason")
            raise RuntimeError(reason if isinstance(reason, str) else f"HTTP {status}")
        if said.get("working") == "what_if":       # the agent is on the map; Arvaken is working the change out (0233)
            sleep(min(2.0, max(0.0, until - clock())))
            continue
        if not told:
            say(SAID_WAITING)
            told = True
        sleep(min(every, max(0.0, until - clock())))


def _what_if(said: dict | None, on_gap: str) -> int:
    """Prints a change's what if, as the app worded it, and what --on-gap makes of it."""
    w = said.get("what_if") if said else None
    w = w if isinstance(w, dict) else {}
    if isinstance(w.get("label"), str):
        print(w["label"] + ":")
    for line in w.get("lines") if isinstance(w.get("lines"), list) else []:
        if isinstance(line, str):
            print("  " + line)
    if isinstance(w.get("stamp"), str):
        print("  " + w["stamp"])
    gap = w.get("gap")
    if gap is False:
        return PASSED
    known = gap is True
    if on_gap == "block":
        print(SAID_GAP_BLOCKED if known else SAID_GAP_UNKNOWN_BLOCKED)
        return BLOCKED
    print(SAID_GAP_WARNED if known else SAID_GAP_UNKNOWN_WARNED)
    return PASSED


def _gate(said: dict | None, on_no: str) -> int:
    reason = str(said.get("reason") or "") if said else ""
    if said and said.get("answer") == "yes":
        print(SAID_YES.format(reason=reason).strip())
        return PASSED
    if said and said.get("answer") == "no":
        print(SAID_NO.format(reason=reason).strip())
    elif said:
        print(SAID_NOT_DETERMINED.format(reason=reason).strip())
    print(SAID_BLOCKED if on_no == "block" else SAID_WARNED)
    return BLOCKED if on_no == "block" else PASSED


def run(args, **over) -> int:
    on_no = args.on_no
    change_file, on_gap = getattr(args, "change", None), getattr(args, "on_gap", None)
    change = None
    if change_file is not None or on_gap is not None:
        if change_file is None or on_gap is None:
            print(CHANGE_NEEDS_ON_GAP if on_gap is None else ON_GAP_NEEDS_CHANGE)
            return 2
        try:
            with change_file:
                change = read_change(change_file.read())
        except (ValueError, OSError, UnicodeDecodeError) as e:
            print(str(e))
            return 2
    try:
        token = ask(key_arn=args.key, engagement=args.engagement, agent=args.agent, on_no=on_no, run_ref=args.run_ref,
                    endpoint=args.endpoint, change=change,
                    **{k: v for k, v in over.items() if k in ("sign", "post", "now")})
        said = answer(token, app=args.app, wait=args.wait,
                      **{k: v for k, v in over.items() if k in ("get", "sleep", "clock", "say")})
    except (RuntimeError, OSError) as e:
        print(SAID_NO_ANSWER.format(why=str(e) or type(e).__name__))
        said = None
    gated = _gate(said, on_no)
    if change is None:
        return gated
    return max(gated, _what_if(said, on_gap))
