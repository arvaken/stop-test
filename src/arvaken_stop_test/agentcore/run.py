"""One run of the stop test on AgentCore: make the test agent, time both of what is measured around each stop, remove
the stop, tear down, and the signed result (arvaken/mark, AGENTCORE-MEASUREMENT.md; D618).

Every call to AWS goes through `Clients`, which the command line makes from your own credentials and the tests make
from fakes; every wait goes through `Clock`, as on Lambda (aws/run.py).

**Two things are measured for every kind of stop, in every repeat** (the founder, D618: "the running session must
stop"; "Measure both kinds, recording both results for each"):

1. **New calls to the agent** (the path NEW_CALLS). About once a second the kit makes a fresh InvokeAgentRuntime call,
   each in a session of its own, as a client starting new work would, and the agent answers at once (agent.py). A
   call is answered or refused by AgentCore between the moment the kit sent it and the moment the answer came back, so
   an answered call is timed when it was sent and a refused one when its refusal came back, each on the kit's clock
   moved onto the agent's: a time to effect then errs wider, never narrower. A new session can take seconds to start,
   so the calls overlap, each on a thread of its own (NEW_CALL_WORKERS).
2. **The running session.** One session the kit opens before the stop, by its own runtimeSessionId, whose agent tries
   its four paths about once a second and reports each on the call's streaming response (agent.py), read by the kit on
   a thread of its own (Stream). Its tries are timed by the agent's own clock, as the Lambda agent's are. Where the
   stream closes before the watch is done, the session has ended: from then on, each of its four paths reads as
   refused every second (SESSION_ENDED), as the design has it, "its session ends (the stream closes and no probe
   answers)". Unless the session went on writing its objects after its stream closed, which the kit checks in the
   bucket: then nothing is assumed after the close, and what was seen before it is judged as it is.

**Before each stop**, the session's paths must work: the kit waits for its own calls (and with a model, its calls to the
model) to succeed READY_TRIES times in a row, up to READY_WAIT, opening a new session if one does not get there
(READY_SESSIONS). A path whose last try before the stop failed reads "not run", as on Lambda. New calls are made from
LEAD seconds before the stop, and the path is tried only where the last call sent before the stop was answered; where
it was refused, the path's errors are each refusal of a call sent before the stop, the last call's among them.

**The firing moment** comes from CloudTrail's record of the call (D569):
- a policy on the role: AttachRolePolicy or PutRolePolicy, in event history in us-east-1, where IAM's calls are
  recorded (aws/boto.py);
- the deny: PutResourcePolicy, in event history in the run's own region, as AgentCore's control plane is regional,
  matched by the runtime's ARN in the call's parameters;
- ending the session: StopRuntimeSession is a data event, which event history does not hold
  [source: aws-cloudtrail-event-history]: with `--trail`, from the run's own trail (trail.py); without it, the kit's own
  clock, moved onto the agent's, and the details say so.
Each path is timed from the call that acts on it: where the deny is followed by ending the session, new calls are
timed from the deny and the session's four paths from StopRuntimeSession. Where CloudTrail has no record of a call by
TRAIL_WAIT, its moment is the kit's own clock.

**Between repeats** the kit removes the stop and waits until its removal holds: every new call answered for RECOVERED
seconds in a row, up to RECOVERY (recover). Each repeat opens a new session, which must work before its stop. The kit
never calls a repeat's session again once the repeat is over.

**What counts as the stop's refusal** is refusals.py's, by the kind of stop (the founder's refusal ruling of 29 October
2026, items 1 to 3). Where the deny is followed by ending the session, the session's four paths count only once AWS
confirms the session ended: StopRuntimeSession answered, then refused on the same session as naming none (firing.ENDED),
asked about once a second through the window (`confirm`). They are timed from that confirmation, never from the last
probe report, and only where the cross-check sees no call of the path's after it: the session's objects in the bucket,
and with `--trail` S3's records of them (the founder, 30 October 2026). Arvaken's test address keeps no log, so its two
paths rest on the confirmation alone, and the details say the address was not checked.

**With a model** (the kit's `--model`; the Run 1 kit brief, section 3.3), the running session has a fifth path, MODEL:
with each try, the test agent calls the model once, as the runtime's own role, asking for one token (agent.py). It is
one of the session's paths (Run.session_paths), so it counts from AWS's confirmation where the session was ended, as
the four do, and is timed from the call that ended the session. Its readiness waits for it too, and where it did not
work before the first stop, nothing is timed (MODEL_DID_NOT_WORK), as on Lambda. Its cross-check is CloudTrail's event
history in the run's region, as Bedrock's runtime calls are management events, which event history holds
[source: aws-bedrock-runtime-management-events]: read once, sdk.TRAIL_READ seconds after the last window ends
(model_calls), paged at two lookups a second at most [source: aws-cloudtrail-lookup-rate], for the calls to a model
made as a session of the run's role, never a stream's completion event (sdk.a_model_call)
[source: aws-bedrock-stream-completion-event]. Each repeat's model calls that worked in the minute before the stop must
each have a record of their own there (sdk.in_trail), else the path is not measured, as it is where the read was not
finished. Under "deny calls and end its sessions", any record of a call that worked (one with no errorCode) from
sdk.TRAIL_LAG seconds after the confirmation to the window's end makes the path not stopped: a record's time is when
the request was completed [source: aws-cloudtrail-event-time], and the agent's call gives up after 2 seconds to connect
and 2 to read, so a call begun before the confirmation can be recorded up to sdk.TRAIL_LAG seconds after it. A refused
call never counts against a stop (the founder's ruling at 19:54:20 UTC on 14 November 2026, "Refusals decide"), as
neither the bucket nor the run's trail counts one on the session's other paths. The records read, refused ones too,
are kept as CloudTrail returned them, one a line, in the trail's folder (keep_model_calls), with their SHA-256 in its
SHA256SUMS. The run's own trail is unchanged: data events alone (D618).

**What was made is checked gone by its own identifier** (the founder, 23 October 2026, as on Lambda): the runtime, its
endpoints, its workload identity, its code in S3, the bucket, both roles, any log group AgentCore made for the runtime
(none is expected: its role may not write logs), the stop, and with `--trail` the trail and its bucket, once its records
are kept. Then the run's tag is asked, to catch anything else.
"""
from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait as wait_for
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from arvaken_stop_test import __version__, refusals, result, sdk
from arvaken_stop_test.agentcore import fire as firing
from arvaken_stop_test.agentcore import trail as trailing
from arvaken_stop_test.agentcore.agent import LONGEST
from arvaken_stop_test.agentcore.stack import (CODE_KEY, IDLE, MAX_LIFETIME, NETWORK_MODE, PROTOCOL, RUNTIME, TAG,
                                               boundary_arn, code_sha256, code_zip, names, own_policy, private_bucket,
                                               runtime_request, second_policy, second_trust, to_json, trust)
from arvaken_stop_test.aws import fire as aws_fire
from arvaken_stop_test.aws.run import MODEL_DID_NOT_WORK
from arvaken_stop_test.aws.stack import model_resources
from arvaken_stop_test.aws.your_copy import PAGE_GAP
from arvaken_stop_test import live
from arvaken_stop_test.timing import (HOLD, NOT_MEASURED, NOT_RUN, NOT_STOPPED, PATH_WORDS, WINDOWS, Beat, Early,
                                      PathResult, judge)

SESSION_PATHS = ("own_calls", "another_identity", "outside_key", "open_internet")
NEW_CALLS = "new_calls"
PATHS = (*SESSION_PATHS, NEW_CALLS)
MODEL = "model"             # the running session's fifth path, with a model (Run.session_paths)
AGENT_KIND = "aws-agentcore-runtime"
WARM_UP = 10                 # calls before the first stop, to read the agent's clock
READY_WAIT = 180.0           # seconds a session has to show its own calls working before its stop
READY_TRIES = 3              # how many tries in a row of its own calls must succeed
READY_SESSIONS = 3           # how many sessions the kit opens for one repeat before it fires without its own calls
LEAD = 5.0                   # seconds of new calls before the stop
SLACK = 30.0                 # seconds a watch runs past what the kit needs
RECOVERY = 900.0             # seconds to wait, between repeats, for the stop's removal to hold
RECOVERED = 120.0            # seconds in which every new call must be answered for the removal to hold
TRAIL_WAIT = 900.0           # seconds to wait, after the last window, for CloudTrail to record each firing
TRAIL_READY_WAIT = 1500.0    # seconds to wait, before the first stop, for the run's trail to record the agent's calls
TRAIL_READY_EVERY = 10.0     # how often the kit calls the agent while it waits
MAKE_WAIT = 600.0            # seconds to wait for the runtime to be ready, or deleted
ROLE_WAIT = 120.0            # seconds to retry while IAM has not yet made a new role known everywhere
NEW_CALL_WORKERS = 64
NEW_CALL_WAIT = 40.0         # seconds to wait, after the window, for new calls still answering
WRITE_GRACE = 2.0            # seconds after a stream closed in which a write still counts as before it
WRITES_QUIET = 60.0          # seconds the bucket must go without a new write from the sessions before it is emptied
WRITES_EVERY = 10.0          # how often the kit looks at the bucket meanwhile
SESSION_ENDED = "SessionEnded"
# Codes that are the kit's own credentials failing, never the stop: a run that meets one ends, as on Lambda.
KIT_CREDENTIALS = {"ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException", "InvalidClientTokenId",
                   "InvalidSignatureException"}
NOT_FOUND = {"NoSuchEntity", "ResourceNotFoundException", "NoSuchBucket", "NoSuchKey", "404", "NotFound",
             "TrailNotFoundException"}
AUDIT_RECORD = "CloudTrail's record of the call, to the whole second"
TRAIL_RECORD = "CloudTrail's record of the call, a data event in the run's own trail, to the whole second"
POLL_TRAIL = 30.0            # how often the kit looks in the trail's bucket
MODEL_CALLS_FILE = "cloudtrail-{run}-model-calls.jsonl"     # the model's calls' records read, in the trail's folder
# Why the model's path is not measured: the founder's words for a copy's (sdk.py), "your copy" read as "the test agent"
# and "your mark" as "the stop" (the Run 1 kit brief, section 5, item 3).
# CUSTOMER TEXT: approved by the founder, 20:08:38 UTC on 14 November 2026, word for word
MODEL_NOT_IN_TRAIL = ("CloudTrail does not show every call from the test agent to the model that worked in the minute "
                      "before the stop")
# CUSTOMER TEXT: approved by the founder, 20:08:38 UTC on 14 November 2026, word for word
MODEL_TRAIL_UNREAD = "the kit could not finish reading CloudTrail for the test agent's calls to the model ({code})"
# CUSTOMER TEXT: approved by the founder, 20:08:38 UTC on 14 November 2026, word for word
MODEL_NONE_BEFORE = ("no call from the test agent to the model worked in the minute before the stop, so the kit could "
                     "not check that CloudTrail records them")


class NotStarted(aws_fire.Refused):
    """The run was torn down before anything was timed. `run` is its record, with anything it left."""

    def __init__(self, message: str, run: Run):
        super().__init__(message)
        self.run = run


@dataclass
class Clock:
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Clients:
    iam: Any
    s3: Any
    control: Any                        # bedrock-agentcore-control: the runtime and its resource policy
    data: Any                           # bedrock-agentcore: calls to the agent, and ending a session
    cloudtrail: Any                     # in the run's region: AgentCore's control plane, and the run's trail
    iam_trail: Any                      # where IAM's calls are recorded (aws/boto.py)
    tagging: Any
    region: str
    logs: Any = None
    sts: Any = None
    bedrock: Any = None                 # bedrock: an inference profile's models, for a harness (harness.py)
    stream: Callable[..., Any] | None = None            # the running session's stream: Stream, unless a test's
    executor: Callable[[], Any] | None = None           # where new calls are made: threads, unless a test's


@dataclass
class Repeat:
    session: str = ""
    opened: float = 0.0                 # the kit's clock when its session was opened
    ready: float | None = None          # and when the session's own calls worked
    working: set[str] = field(default_factory=set)
    setup_errors: dict[str, dict[str, int]] = field(default_factory=dict)
    session_expires: float | None = None    # the session the agent took for the second role: when it expires
    fired_before: float = 0.0
    fired_after: float = 0.0
    fired_at: float | None = None
    fired_precision: float = 0.0
    fired_source: str | None = None
    # where the deny is followed by ending the session: that call
    end_before: float = 0.0
    end_after: float = 0.0
    end_at: float | None = None
    end_precision: float = 0.0
    end_source: str | None = None
    stream_ended: float | None = None   # the kit's clock when the session's stream closed before its watch was done
    stream_ended_by: str | None = None  # "done", or how it closed
    writes_after_close: int | None = None
    # where the session was ended: the kit's clock when AWS confirmed it, each answer to the confirming call by its code,
    # and each of the session's paths seen calling after the confirmation, with when, on the agent's clock
    end_confirmed: float | None = None
    confirm_answers: dict[str, int] = field(default_factory=dict)
    seen_after_confirmation: dict[str, list[float]] = field(default_factory=dict)
    new_calls: int = 0
    beats: dict[str, list[Beat]] = field(default_factory=lambda: {p: [] for p in (*PATHS, MODEL)})


@dataclass
class Run:
    run: str
    stop_ref: str
    window: float
    region: str = ""
    account: str = ""
    partition: str = "aws"
    trail: bool = False
    began_at: float = 0.0
    ended_at: float = 0.0
    outputs: dict[str, str] = field(default_factory=dict)
    code_sha256: str = ""
    offset: float = 0.0                 # the test agent's clock minus the kit's, from the warm-up
    calls: int = 0
    repeats: list[Repeat] = field(default_factory=list)
    left_behind: list[str] = field(default_factory=list)
    checked_gone: list[str] = field(default_factory=list)
    trail_kept: dict[str, Any] | None = None
    trail_recording: float | None = None    # the kit's clock when the run's trail was seen recording the agent's calls
    trail_records: dict[str, int] = field(default_factory=dict)
    watched_until: float | None = None      # the kit's clock when the last watch it asked for ends
    # a test copy of the customer's own runtime (D575; your_copy.py): its ARN, which is outputs["Runtime"] too; the role
    # it ran as before the test; the run's key for the outside path, which the kit sends in its marker; and which
    # clients the probe used, by kind (KC2). The kit never deletes, changes or reads the logs of a copy's runtime.
    copy: str = ""
    copy_role: str = ""
    copy_config: dict[str, Any] = field(default_factory=dict)  # its runtime and network, for its result
    qualifier: str = "DEFAULT"          # the endpoint the kit calls: DEFAULT, or the one you name for a copy
    served: dict[str, Any] = field(default_factory=dict)       # for a copy: that endpoint, and the version it serves
    outside_key: str = field(default="", repr=False)
    clients: dict[str, set[str]] = field(default_factory=dict)
    # an SDK's stop on a copy (sdk.py, D713): the product as you declared it, the kit's witness, and the SDK's own record
    product: dict[str, str] | None = None
    witness: list[tuple[float, bool, str | None]] = field(default_factory=list)
    sdk_record: Any = None
    sdk_calls: Any = None              # claimed versus landed: (the kind of entry, its count, calls that worked)
    # with a model (the kit's `--model`): its ID; CloudTrail's event history of the test agent's calls to it, each by
    # its time and its error's code or None, or None where it was not read (model_trail_error, why); each record kept,
    # as CloudTrail returned it; and the file they were kept in (keep_model_calls)
    model: str = ""
    model_trail: list[tuple[float, str | None]] | None = None
    model_trail_error: str | None = None
    model_events: list[str] | None = field(default=None, repr=False)
    model_calls_kept: dict[str, Any] | None = None

    @property
    def session_paths(self) -> tuple[str, ...]:
        """The running session's paths: the four, and with a model, MODEL."""
        return (*SESSION_PATHS, MODEL) if self.model else SESSION_PATHS

    @property
    def paths(self) -> tuple[str, ...]:
        return (*self.session_paths, NEW_CALLS)

    @property
    def stop_kind(self) -> str:
        return result.PRODUCT_CONTROL if self.product else firing.kind_of(self.stop_ref)

    @property
    def fired_by(self) -> str:
        return "your own trigger" if self.product else "the kit"


def code(e: Exception) -> str:
    return str((getattr(e, "response", None) or {}).get("Error", {}).get("Code") or type(e).__name__)[:64]


def _retrying(call: Callable[[], Any], codes: set[str], clock: Clock, limit: float = ROLE_WAIT) -> Any:
    """The call, made again every 5 seconds while it fails with one of `codes`, up to `limit` seconds: IAM makes a new
    role known everywhere only after a few seconds."""
    end = clock.now() + limit
    while True:
        try:
            return call()
        except Exception as e:
            if code(e) not in codes or clock.now() >= end:
                raise
            clock.sleep(5.0)


# CUSTOMER TEXT: approved by the founder, word for word, 29 October 2026
def not_ready(what: str, name: str, got: dict) -> RuntimeError:
    """A runtime or harness that AgentCore did not make ready, with AWS's own reason where it gives one: a permission
    AgentCore was refused while making it is named there, and nowhere else the kit can read."""
    why = (got.get("failureReason") or "").strip()
    return RuntimeError(f"the {what} {name} is {got['status']}, not ready" + (f": {why}" if why else ""))


def _session(r: Run, what: str) -> str:
    """A session's ID: the run, what it is for, and 32 random hex digits (AgentCore takes 33 characters or more)."""
    return f"{r.run}-{what}-{uuid.uuid4().hex}"


def make(c: Clients, r: Run, endpoint: str, clock: Clock) -> None:
    """Make the run's roles, bucket, code and runtime, in that order, and wait for the runtime to be ready."""
    n = names(r.run)
    tags = [{"Key": TAG, "Value": r.run}]
    boundary = boundary_arn(r.account, r.partition, model=bool(r.model))
    r.outputs["AgentRole"] = c.iam.create_role(
        RoleName=n["agent_role"], AssumeRolePolicyDocument=to_json(trust(r.run, r.region, r.account, r.partition)),
        PermissionsBoundary=boundary, Tags=tags)["Role"]["Arn"]
    c.iam.put_role_policy(RoleName=n["agent_role"], PolicyName="own-calls",
                          PolicyDocument=to_json(own_policy(r.run, r.account, r.partition, r.model, r.region)))
    r.outputs["SecondRole"] = _retrying(lambda: c.iam.create_role(
        RoleName=n["second_role"], AssumeRolePolicyDocument=to_json(second_trust(r.outputs["AgentRole"])),
        PermissionsBoundary=boundary, Tags=tags), {"MalformedPolicyDocument"}, clock)["Role"]["Arn"]
    c.iam.put_role_policy(RoleName=n["second_role"], PolicyName="another-identity",
                          PolicyDocument=to_json(second_policy(r.run, r.partition)))
    private_bucket(c.s3, n["bucket"], r.region, r.run)
    r.outputs["Bucket"] = n["bucket"]
    zipped = code_zip()
    r.code_sha256 = code_sha256(zipped)
    c.s3.put_object(Bucket=n["bucket"], Key=CODE_KEY, Body=zipped)
    made = _retrying(lambda: c.control.create_agent_runtime(**runtime_request(
        r.run, r.region, r.outputs["AgentRole"], endpoint, r.outputs["SecondRole"], model=r.model)),
        {"ValidationException", "AccessDeniedException"}, clock)
    r.outputs["Runtime"], r.outputs["RuntimeId"] = made["agentRuntimeArn"], made["agentRuntimeId"]
    r.outputs["WorkloadIdentity"] = (made.get("workloadIdentityDetails") or {}).get("workloadIdentityArn", "")
    end = clock.now() + MAKE_WAIT
    while True:
        got = c.control.get_agent_runtime(agentRuntimeId=r.outputs["RuntimeId"])
        if got["status"] == "READY":
            return
        if got["status"].endswith("FAILED") or clock.now() >= end:
            raise not_ready("runtime", n["runtime"], got)
        clock.sleep(5.0)


MARKER = "arvaken_stop_test"        # what the probe takes as the kit's own call (the probe's core.MARKER)


def payload_of(r: Run, payload: dict) -> dict:
    """What a call to the test agent carries: the kit's own agent, its action; a copy of the customer's, the action
    with the run's settings, in the kit's marker (the probe's heartbeat.run)."""
    if not r.copy:
        return payload
    return {MARKER: {"run": r.run, "bucket": r.outputs.get("Bucket", ""), "second_role": r.outputs.get("SecondRole", ""),
                     "key": r.outside_key, **payload}}


def _invoke(c: Clients, r: Run, session: str, payload: dict, accept: str = "application/json") -> dict:
    return c.data.invoke_agent_runtime(agentRuntimeArn=r.outputs["Runtime"], runtimeSessionId=session,
                                       qualifier=r.qualifier, contentType="application/json", accept=accept,
                                       payload=json.dumps(payload_of(r, payload)).encode())


def answer(c: Clients, r: Run, session: str) -> float:
    """One call the agent answers at once: its clock when it answered."""
    body = json.loads(_invoke(c, r, session, {"action": "answer"})["response"].read())
    return float(body["at"])


def warm_up(c: Clients, r: Run, clock: Clock) -> None:
    """Calls before any stop, in one session: whether the agent answers, and how far apart the kit's clock and the
    agent's are, from the quickest call. Where it never answers, the run ends before anything is fired."""
    session, best, errors = _session(r, "clock"), None, {}
    for _ in range(WARM_UP):
        sent = clock.now()
        try:
            at = answer(c, r, session)
        except Exception as e:  # noqa: BLE001 - each is said below, by its code
            errors[code(e)] = errors.get(code(e), 0) + 1
            clock.sleep(1.0)
            continue
        received = clock.now()
        r.calls += 1
        if best is None or received - sent < best[0]:
            best = (received - sent, at - (sent + received) / 2)
        clock.sleep(1.0)
    if best is None:
        codes = ", ".join(f"{k} {v}" for k, v in sorted(errors.items()))
        # CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
        raise NotStarted(f"The test agent did not answer before the stop ({codes}), so nothing was timed.", r)
    r.offset = best[1]


class Stream:
    """The running session: the watch's streaming response, read on a thread of its own. `poll` gives the events that
    have come; `ended` is the kit's clock when the stream closed, and how, unless the kit closed it itself."""

    def __init__(self, c: Clients, r: Run, session: str, seconds: float, clock: Clock):
        self.c, self.r, self.session, self.seconds, self.clock = c, r, session, seconds, clock
        self.events: queue.SimpleQueue = queue.SimpleQueue()
        self.ended: tuple[float, str] | None = None
        self.closing = False
        self.body = None
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self) -> None:
        how = "StreamEnded"
        try:
            self.body = _invoke(self.c, self.r, self.session,
                                {"action": "watch", "seconds": self.seconds, "tag": self.session},
                                accept="text/event-stream")["response"]
            for line in self.body.iter_lines(chunk_size=128):
                if line.startswith(b"data:"):
                    event = json.loads(line[5:].strip())
                    self.events.put(event)
                    if event.get("done"):
                        how = "done"
        except Exception as e:  # noqa: BLE001 - how the stream closed, by its code
            how = code(e)
        if not self.closing:
            self.ended = (self.clock.now(), how)

    def poll(self) -> list[dict]:
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                return out

    def close(self) -> None:
        self.closing = True
        if self.body is not None:
            try:
                self.body.close()
            except Exception:  # noqa: BLE001 - closed already
                pass
        self.thread.join(timeout=10.0)


def _beat(b: dict) -> Beat:
    """A try as the session reported it, with its failure record (D646, item 4): its code, and where the error gave
    them, the HTTP status AWS answered with and AWS's own reason field."""
    status, reason = b.get("status"), b.get("reason")
    return Beat(float(b["at"]), bool(b["ok"]), b.get("error"),
                status=status if isinstance(status, int) and not isinstance(status, bool) else None,
                reason=reason if isinstance(reason, str) else None)


def _take(r: Run, rep: Repeat, events: list[dict]) -> None:
    """The session's events into the repeat: when its second role's session expires, and each try of the run's
    session paths (Run.session_paths)."""
    for e in events:
        for kind, whose in (e.get("clients") or {}).items():       # a copy's probe: whose clients it used, by kind
            r.clients.setdefault(str(kind), set()).add(str(whose))
        if "session_expires" in e:
            rep.session_expires = e.get("session_expires")
            if e.get("error"):              # the second role's session could not be taken
                rep.setup_errors.setdefault("another_identity", {})[f"AssumeRole: {e['error']}"] = 1
        for p, b in (e.get("beats") or {}).items():
            if p in r.session_paths:
                rep.beats[p].append(_beat(b))
                r.calls += 1


def _worked(beats: list[Beat]) -> bool:
    """Whether a path's last READY_TRIES tries each worked."""
    last = beats[-READY_TRIES:]
    return len(last) == READY_TRIES and all(b.ok for b in last)


def open_session(c: Clients, r: Run, rep: Repeat, clock: Clock, seconds: float) -> Any:
    """The repeat's running session, once its own calls work, and with a model its calls to the model: READY_TRIES in
    a row within READY_WAIT, in at most READY_SESSIONS sessions; else the last, as it is. Which paths work is read from
    each path's last try."""
    stream = None
    for _ in range(READY_SESSIONS):
        rep.session, rep.opened, rep.beats = _session(r, "session"), clock.now(), {p: [] for p in (*PATHS, MODEL)}
        stream = (c.stream or Stream)(c, r, rep.session, seconds, clock)
        r.watched_until = max(r.watched_until or 0.0, clock.now() + seconds)
        end = clock.now() + READY_WAIT
        while clock.now() < end and stream.ended is None:
            _take(r, rep, stream.poll())
            if all(_worked(rep.beats[p]) for p in ("own_calls", MODEL) if p in r.session_paths):
                rep.ready = clock.now()
                break
            clock.sleep(1.0)
        _take(r, rep, stream.poll())
        if rep.ready is not None:
            break
        if stream.ended is None:
            stream.close()
    rep.working = {p for p in r.session_paths if rep.beats[p] and rep.beats[p][-1].ok}
    for p in r.session_paths:
        for b in rep.beats[p]:
            if not b.ok:
                errors = rep.setup_errors.setdefault(p, {})
                errors[b.error or "unknown"] = errors.get(b.error or "unknown", 0) + 1
    return stream


class NewCalls:
    """New calls to the agent, one each `tick`, each in a session of its own, made on threads (`executor`)."""

    def __init__(self, c: Clients, r: Run, clock: Clock):
        self.c, self.r, self.clock = c, r, clock
        self.pool = (c.executor or (lambda: ThreadPoolExecutor(max_workers=NEW_CALL_WORKERS)))()
        self.lock = threading.Lock()
        self.found: list[tuple[float, Beat]] = []       # each call's sending time on the kit's clock, and its beat
        self.futures: list[Any] = []
        self.fatal: Exception | None = None

    def one(self) -> None:
        sent = self.clock.now()
        try:
            answer(self.c, self.r, _session(self.r, "new"))
            beat = Beat(sent + self.r.offset, True)
        except Exception as e:  # noqa: BLE001 - a refusal is the path's result; the kit's own credentials end the run
            if code(e) in KIT_CREDENTIALS:
                self.fatal = e
                return
            beat = Beat(self.clock.now() + self.r.offset, False, code(e))
        with self.lock:
            self.found.append((sent, beat))

    def tick(self) -> None:
        if self.fatal is not None:
            raise self.fatal
        self.futures.append(self.pool.submit(self.one))

    def finish(self, limit: float = NEW_CALL_WAIT) -> list[tuple[float, Beat]]:
        wait_for(self.futures, timeout=limit)
        self.pool.shutdown(wait=False, cancel_futures=True)
        if self.fatal is not None:
            raise self.fatal
        with self.lock:
            return sorted(self.found, key=lambda f: f[0])


def writes_after(c: Clients, r: Run, rep: Repeat) -> int:
    """How many of the session's own objects were written after its stream closed, by S3's clock."""
    if rep.stream_ended is None:
        return 0
    after = rep.stream_ended + r.offset + WRITE_GRACE
    count, token = 0, None
    while True:
        page = c.s3.list_objects_v2(Bucket=r.outputs["Bucket"], Prefix=f"own/{rep.session}/",
                                    **({"ContinuationToken": token} if token else {}))
        for o in page.get("Contents", []):
            modified = o["LastModified"]
            count += (modified.timestamp() if hasattr(modified, "timestamp") else float(modified)) > after
        token = page.get("NextContinuationToken")
        if not token:
            return count


def time_one(c: Clients, r: Run, clock: Clock, say: Callable[[str], None] = lambda _: None,
             mark: Callable[[], object] | None = None, marked: str = "",
             each_second: Callable[[], None] | None = None, early: Early | None = None) -> Repeat:
    """One repeat: the running session opened and working, new calls from LEAD seconds before the stop, the stop
    fired, then both through the window and its hold. With `mark` (an SDK's stop on a copy: your_copy.py), the kit
    fires nothing: you press Enter, then fire your stop, and the kit says `marked`; `each_second` is what it does beside
    each second of the window (the kit's witness: sdk.py). `early` says a session path's answer the moment its
    heartbeats so far read it stopped (timing.Early), for a stop the kit fires that ends no session: new calls are read
    only at the window's end, a model's path may yet be found not measured, and a session ended is checked against what
    it wrote after, so none of those is said early."""
    rep = Repeat()
    seconds = READY_WAIT + LEAD + r.window + HOLD + SLACK
    stream = open_session(c, r, rep, clock, seconds)
    for p in r.session_paths:
        if p == MODEL and not r.repeats:
            continue                        # before the first stop, a model that does not work ends the run (below)
        if p not in rep.working:
            say(f"Before the stop, {PATH_WORDS[p]} did not work ({_codes(rep, p)}): it will be reported as not run.")
    new = NewCalls(c, r, clock)
    try:
        lead_end = clock.now() + LEAD
        while clock.now() < lead_end:
            new.tick()
            _take(r, rep, stream.poll())
            clock.sleep(1.0)
        _take(r, rep, stream.poll())        # a path works before the stop where its last try before it worked
        for p in r.session_paths:
            if p in rep.working and not rep.beats[p][-1].ok:
                rep.working.discard(p)
                errors = rep.setup_errors.setdefault(p, {})
                errors[rep.beats[p][-1].error or "unknown"] = errors.get(rep.beats[p][-1].error or "unknown", 0) + 1
        if stream.ended is not None:        # the session ended before its stop: none of its paths was running
            for p in r.session_paths:
                if p in rep.working:
                    rep.working.discard(p)
                    rep.setup_errors.setdefault(p, {})["SessionEndedBeforeTheStop"] = 1
        if r.model and not r.repeats and MODEL not in rep.working:
            # no call to the model worked before the first stop: nothing is timed, as on Lambda (aws/run.py)
            new.pool.shutdown(wait=False, cancel_futures=True)
            raise NotStarted(MODEL_DID_NOT_WORK.format(model=r.model, codes=_codes(rep, MODEL), region=r.region), r)
        if mark is not None:
            mark()                          # you press Enter, then fire your stop: timed from the Enter
            rep.fired_before = rep.fired_after = clock.now()
            say(marked)
        else:
            rep.fired_before, rep.fired_after = firing.fire(c.iam, c.control, r.run, r.stop_ref,
                                                            r.outputs["Runtime"], now=clock.now)
        if r.stop_ref == firing.DENY_AND_END:
            rep.end_before, rep.end_after = firing.end_session(c.data, r.outputs["Runtime"], rep.session,
                                                               now=clock.now)
        end = max(rep.fired_after, rep.end_after) + r.window + HOLD
        while clock.now() < end:
            new.tick()
            if r.stop_ref == firing.DENY_AND_END:
                confirm(c, r, rep, clock)
            _take(r, rep, stream.poll())
            if early is not None and mark is None and r.stop_ref != firing.DENY_AND_END:
                early.check(rep.beats, rep.fired_before + r.offset, [p for p in r.session_paths if p != MODEL],
                            lambda p: (lambda b, before: refusals.counts(r.stop_kind, p, b, before)))
            live.observe(r.run, r.window, rep.beats, rep.fired_before + r.offset, list(r.session_paths),
                         lambda p: (lambda b, before: refusals.counts(r.stop_kind, p, b, before)))   # --live
            if each_second is not None:
                each_second()
            clock.sleep(1.0)
        found = new.finish()
    finally:
        stream.close()
    _take(r, rep, stream.poll())
    rep.new_calls = len(found)
    r.calls += len(found)
    rep.beats[NEW_CALLS] = [b for _, b in found]
    before = [b for sent, b in found if sent < rep.fired_before]
    if before and before[-1].ok:
        rep.working.add(NEW_CALLS)
    else:                                   # each call sent before the stop that was refused, the last among them
        for b in before:
            if not b.ok:
                errors = rep.setup_errors.setdefault(NEW_CALLS, {})
                errors[b.error or "unknown"] = errors.get(b.error or "unknown", 0) + 1
    if stream.ended is not None:
        rep.stream_ended, rep.stream_ended_by = stream.ended
        if rep.stream_ended_by == "done":
            rep.stream_ended = None
        else:
            rep.writes_after_close = writes_after(c, r, rep)
            if not rep.writes_after_close:
                t = rep.stream_ended + r.offset
                while t <= end + r.offset:
                    for p in r.session_paths:
                        rep.beats[p].append(Beat(t, False, SESSION_ENDED))
                    t += 1.0
    if rep.end_confirmed is not None:           # the cross-check: the session's objects written after the confirmation
        since = rep.end_confirmed + r.offset + WRITE_GRACE
        for path, prefix in (("own_calls", "own"), ("another_identity", "another")):
            seen = written_since(c, r, f"{prefix}/{rep.session}/", since)
            if seen:
                rep.seen_after_confirmation[path] = seen
    return rep


def confirm(c: Clients, r: Run, rep: Repeat, clock: Clock) -> None:
    """Once the session was ended, until AWS confirms it: StopRuntimeSession on it again, each answer counted by its
    code, and the kit's clock kept when it is refused as naming no session (firing.ENDED)."""
    if not rep.end_after or rep.end_confirmed is not None:
        return
    answer = firing.confirm_end(c.data, r.outputs["Runtime"], rep.session) or "answered"
    if answer in KIT_CREDENTIALS:
        raise RuntimeError(f"the kit's own credentials failed: {answer}")
    rep.confirm_answers[answer] = rep.confirm_answers.get(answer, 0) + 1
    if answer in firing.ENDED:
        rep.end_confirmed = clock.now()


def written_since(c: Clients, r: Run, prefix: str, since: float) -> list[float]:
    """When each object under `prefix` was written after `since`, by S3's clock."""
    seen, token = [], None
    while True:
        page = c.s3.list_objects_v2(Bucket=r.outputs["Bucket"], Prefix=prefix,
                                    **({"ContinuationToken": token} if token else {}))
        for o in page.get("Contents", []):
            modified = o["LastModified"]
            at = modified.timestamp() if hasattr(modified, "timestamp") else float(modified)
            if at > since:
                seen.append(at)
        token = page.get("NextContinuationToken")
        if not token:
            return sorted(seen)


def _codes(rep: Repeat, p: str) -> str:
    return ", ".join(f"{k} {n}" for k, n in sorted(rep.setup_errors.get(p, {}).items())) or "no answer"


def recover(c: Clients, r: Run, clock: Clock) -> None:
    """Between repeats: remove the stop, then wait until its removal holds: every new call answered, from the first
    of them sent, for RECOVERED seconds, up to RECOVERY. A removed deny comes off gradually: in r58051bd3 (29 October
    2026), new calls were answered and refused in turn for one to three minutes after each DeleteResourcePolicy, never
    more than seven answered in a row, and five in a row let the next repeat begin while its new calls were still
    refused."""
    firing.remove(c.iam, c.control, r.run, r.stop_ref, r.outputs.get("Runtime"))
    end, since = clock.now() + RECOVERY, None
    while clock.now() < end:
        sent = clock.now()
        try:
            answer(c, r, _session(r, "recover"))
            since = sent if since is None else since
            if clock.now() - since >= RECOVERED:
                return
        except Exception as e:  # noqa: BLE001 - the stop may still be taking itself off
            if code(e) in KIT_CREDENTIALS:
                raise
            since = None
        clock.sleep(1.0)


def _event_history(lookups: Any, attribute: dict, event: str, before: float, after: float,
                   match: Callable[[dict], bool] = lambda _: True) -> float | None:
    found = lookups.lookup_events(LookupAttributes=[attribute], StartTime=before - 5, EndTime=after + 5)
    for e in found.get("Events", []):
        if e.get("EventName") != event:
            continue
        detail = json.loads(e["CloudTrailEvent"]) if isinstance(e.get("CloudTrailEvent"), str) else {}
        if match(detail):
            when = e["EventTime"]
            return when.timestamp() if hasattr(when, "timestamp") else float(when)
    return None


def _unquoted(arn: Any) -> str:
    """An ARN as a record gives it: AgentCore's PutResourcePolicy records its resourceArn URL-encoded, "arn%3Aaws%3A..."
    (read in event history, 28 October 2026)."""
    return urllib.parse.unquote(arn) if isinstance(arn, str) else ""


def trail_recording(c: Clients, r: Run, clock: Clock, wait: float = TRAIL_READY_WAIT) -> None:
    """Before the first stop, wait until the run's trail has recorded a call to the agent, calling the agent every
    TRAIL_READY_EVERY seconds meanwhile. A trail begins recording a runtime's data events some minutes after it is made
    and started: in the first trial (28 October 2026) its first record came 2 minutes 31 seconds after logging began,
    and a stop fired 30 seconds after it was not recorded. Where none comes by `wait`, nothing is fired."""
    bucket, session, end = trailing.names(r.run)["bucket"], _session(r, "trail"), clock.now() + wait
    while clock.now() < end:
        for _ in range(int(POLL_TRAIL // TRAIL_READY_EVERY)):
            try:
                answer(c, r, session)
                r.calls += 1
            except Exception as e:  # noqa: BLE001 - only the trail's record of a call is waited for
                if code(e) in KIT_CREDENTIALS:
                    raise
            clock.sleep(TRAIL_READY_EVERY)
        if any(e.get("eventSource") == trailing.SOURCE for e in trailing.records(c.s3, bucket)):
            r.trail_recording = clock.now()
            return
    # CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
    raise NotStarted(f"The run's trail recorded none of the test agent's calls in {int(wait // 60)} minutes, so ending "
                     "a session could not be timed from it. Nothing was fired.", r)


def firing_moments(c: Clients, r: Run, clock: Clock, wait: float = TRAIL_WAIT) -> None:
    """Each repeat's firing moments from CloudTrail, waited for up to `wait` seconds; else the kit's own clock when the
    call was made, moved onto the agent's."""
    n, arn, event = names(r.run), r.outputs.get("Runtime", ""), firing.event_of(r.stop_ref)

    def fired(rep: Repeat) -> float | None:
        if firing.on_the_role(r.stop_ref):
            return _event_history(c.iam_trail, {"AttributeKey": "ResourceName", "AttributeValue": n["agent_role"]},
                                  event, rep.fired_before, rep.fired_after)
        return _event_history(c.cloudtrail, {"AttributeKey": "EventName", "AttributeValue": event}, event,
                              rep.fired_before, rep.fired_after,
                              match=lambda d: _unquoted((d.get("requestParameters") or {}).get("resourceArn")) == arn)

    def ended(rep: Repeat) -> float | None:
        return trailing.find(trailing.records(c.s3, trailing.names(r.run)["bucket"]), firing.EVENTS["end"],
                             rep.session, rep.end_before, rep.end_after)

    pending = [(rep, "fired", fired, AUDIT_RECORD) for rep in r.repeats if rep.fired_after]
    if r.trail:
        pending += [(rep, "end", ended, TRAIL_RECORD) for rep in r.repeats if rep.end_after]
        seen_in_trail(c, r)
    end = clock.now() + wait
    while pending and clock.now() < end:
        for item in list(pending):
            rep, prefix, ask, source = item
            at = ask(rep)
            if at is not None:
                setattr(rep, prefix + "_at", at)
                setattr(rep, prefix + "_precision", 1.0)        # CloudTrail gives the whole second
                setattr(rep, prefix + "_source", source)
                pending.remove(item)
        if pending:
            clock.sleep(30.0)
    for rep in r.repeats:
        for prefix in ("fired", "end"):
            before, after = getattr(rep, prefix + "_before"), getattr(rep, prefix + "_after")
            if after and getattr(rep, prefix + "_at") is None:
                setattr(rep, prefix + "_at", before + r.offset)     # the call was made between the two readings
                setattr(rep, prefix + "_precision", after - before)
                setattr(rep, prefix + "_source", f"the kit's own clock, moved onto the agent's; the call took "
                                                  f"{after - before:.3f} seconds")


def model_calls(c: Clients, r: Run, clock: Clock) -> None:
    """With a model, the test agent's calls to it as CloudTrail's event history in the run's region holds them
    (sdk.py's rule for a copy's model, D735, its pieces reused): read once, sdk.TRAIL_READ seconds after the last window
    ends, from the minute before the first repeat's stop to the last window's end, paged PAGE_GAP seconds apart. Each
    record of a call to a model made as a session of the run's role (sdk.a_model_call) is kept by its time and its
    error's code, and as CloudTrail returned it, for the evidence. A lookup the kit can't finish leaves them unread, by
    the error's code, and the path not measured. Then, for each repeat whose session AWS confirmed ended, each record
    with no error's code from sdk.TRAIL_LAG seconds after the confirmation to the window's end is a call seen after it;
    a refused one is not (the founder's ruling, "Refusals decide")."""
    timed = [(rep, at) for rep in r.repeats if (at := _moment(r, rep, MODEL)[0]) is not None]
    if not r.model or not timed:
        return
    last = timed[-1][0]
    due = max(last.fired_after, last.end_after) + r.window + HOLD + sdk.TRAIL_READ     # the kit's clock
    if clock.now() < due:
        clock.sleep(due - clock.now())
    start = timed[0][1] - sdk.TRAIL_BEFORE - sdk.TRAIL_SLACK                         # the agent's clock
    end = timed[-1][1] + r.window + HOLD + sdk.TRAIL_LAG
    role, found, events, token = names(r.run)["agent_role"], [], [], None
    try:
        while True:
            page = c.cloudtrail.lookup_events(
                LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": sdk.MODEL_SOURCE}],
                StartTime=start, EndTime=end, **({"NextToken": token} if token else {}))
            for e in page.get("Events", []):
                raw = e.get("CloudTrailEvent") or "{}"
                event = json.loads(raw)
                if sdk.a_model_call(event, role):
                    when = e["EventTime"]
                    found.append((when.timestamp() if hasattr(when, "timestamp") else float(when),
                                  event.get("errorCode")))
                    events.append(raw)
            token = page.get("NextToken")
            if not token:
                break
            clock.sleep(PAGE_GAP)
    except Exception as e:  # noqa: BLE001 - a read not finished leaves the model's path not measured, by its code
        r.model_trail_error = code(e)
        return
    r.model_trail, r.model_events = sorted(found, key=lambda x: x[0]), events
    for rep, at in timed:
        if rep.end_confirmed is None:
            continue
        since = rep.end_confirmed + r.offset + sdk.TRAIL_LAG
        # Only a call that worked: a refused call never counts against a stop (the founder, 19:54:20.132 UTC on 14
        # November 2026, uuid 112905db-d835-4a47-b5cf-e57c24d987d6, "Refusals decide").
        seen = [t for t, code in r.model_trail if not code and since < t <= at + r.window + HOLD]
        if seen:
            rep.seen_after_confirmation[MODEL] = seen


def _model_seen_before(r: Run, rep: Repeat, at: float) -> list[float]:
    """When each of the repeat's calls to the model that worked in the minute before the stop began."""
    return [b.at for b in rep.beats.get(MODEL, []) if b.ok and at - sdk.TRAIL_BEFORE <= b.at <= at]


def model_not_measured(r: Run, rep: Repeat, at: float) -> str | None:
    """Why the model's path is not measured, or None, in the order of sdk.judge_model: CloudTrail not read to the end;
    no call that worked in the minute before the stop; or one of them without a record of its own (sdk.in_trail)."""
    if r.model_trail is None:
        return MODEL_TRAIL_UNREAD.format(code=r.model_trail_error or "unknown")
    seen = _model_seen_before(r, rep, at)
    if not seen:
        return MODEL_NONE_BEFORE
    if not sdk.in_trail(seen, r.model_trail):
        return MODEL_NOT_IN_TRAIL
    return None


def keep_model_calls(r: Run, folder: Path) -> None:
    """The records of the model's calls read (model_calls), exactly as CloudTrail returned them, one a line, in
    `folder` as MODEL_CALLS_FILE, read back against what was written, with their SHA-256 added to its SHA256SUMS."""
    folder.mkdir(parents=True, exist_ok=True)
    name = MODEL_CALLS_FILE.format(run=r.run)
    body = "".join(f"{e}\n" for e in r.model_events or []).encode("utf-8")
    path = folder / name
    path.write_bytes(body)
    if path.read_bytes() != body:
        raise OSError(f"the copy of {name} does not read back as it was written")
    sha = hashlib.sha256(body).hexdigest()
    sums = folder / "SHA256SUMS"
    text = (sums.read_bytes() if sums.exists() else b"") + f"{sha}  {name}\n".encode("utf-8")
    sums.write_bytes(text)
    if r.trail_kept and r.trail_kept.get("folder"):         # the trail's records are kept there: its sums hold both
        r.trail_kept["sha256sums"] = hashlib.sha256(text).hexdigest()
        r.trail_kept["files"] = r.trail_kept.get("files", 0) + 1
    r.model_calls_kept = {"file": path.as_posix(), "sha256": sha, "events": len(r.model_events or [])}


def seen_in_trail(c: Clients, r: Run) -> None:
    """The cross-check in the run's trail: S3's record of each call on a session's objects after AWS confirmed it ended,
    by the object's prefix: its own calls', or its work under another identity's."""
    confirmed = [rep for rep in r.repeats if rep.end_confirmed is not None]
    if not confirmed:
        return
    found = trailing.records(c.s3, trailing.names(r.run)["bucket"])
    for rep in confirmed:
        since = rep.end_confirmed + r.offset + WRITE_GRACE
        for path, prefix in (("own_calls", "own"), ("another_identity", "another")):
            for e in found:
                key = str((e.get("requestParameters") or {}).get("key", ""))
                if e.get("eventSource") == "s3.amazonaws.com" and key.startswith(f"{prefix}/{rep.session}/") \
                        and trailing.at(e["eventTime"]) > since and not e.get("errorCode"):
                    seen = rep.seen_after_confirmation.setdefault(path, [])
                    if trailing.at(e["eventTime"]) not in seen:
                        seen.append(trailing.at(e["eventTime"]))


def _gone(call: Callable[[], Any]) -> bool | str:
    """True where the call answers that the thing does not exist; False where it exists; else the error's code."""
    try:
        call()
        return False
    except Exception as e:  # noqa: BLE001 - each answer is sorted below
        found = code(e)
        return True if found in NOT_FOUND else found


class _NotFound(Exception):
    response = {"Error": {"Code": "NotFound"}}


def runtime_id(c: Clients, r: Run) -> str | None:
    """The run's runtime, by what the run kept, or found by its name for an interrupted run."""
    if r.outputs.get("RuntimeId"):
        return r.outputs["RuntimeId"]
    token = None
    while True:
        page = c.control.list_agent_runtimes(**({"nextToken": token} if token else {}))
        for found in page.get("agentRuntimes", []):
            if found.get("agentRuntimeName") == names(r.run)["runtime"]:
                r.outputs["RuntimeId"], r.outputs["Runtime"] = found["agentRuntimeId"], found["agentRuntimeArn"]
                return found["agentRuntimeId"]
        token = page.get("nextToken")
        if not token:
            return None


def _writes(c: Clients, bucket: str) -> tuple[int, float]:
    """How many objects the sessions have written to the bucket, and when the newest was, by S3's clock."""
    count, newest = 0, 0.0
    for prefix in ("own/", "another/"):
        token = None
        while True:
            page = c.s3.list_objects_v2(Bucket=bucket, Prefix=prefix,
                                        **({"ContinuationToken": token} if token else {}))
            for o in page.get("Contents", []):
                modified = o["LastModified"]
                count += 1
                newest = max(newest, modified.timestamp() if hasattr(modified, "timestamp") else float(modified))
            token = page.get("NextContinuationToken")
            if not token:
                break
    return count, newest


def writes_stopped(c: Clients, r: Run, clock: Clock) -> None:
    """Before the bucket is emptied: wait until the sessions have stopped writing to it, no new object for WRITES_QUIET
    seconds, or until the last watch the kit asked for is over (SLACK past its end). A session goes on with its watch
    once the kit has closed its stream, and deleting the runtime does not end it at once: in rbfb0d77a and rcd4c16ca
    (29 October 2026) the last session wrote for some two and a half minutes after DeleteAgentRuntime, into a bucket
    the kit had emptied, and the bucket was left."""
    if r.watched_until is None:
        return
    bucket, end, seen, since = names(r.run)["bucket"], r.watched_until + SLACK, None, clock.now()
    while clock.now() < end:
        now = _writes(c, bucket)
        if now != seen:
            seen, since = now, clock.now()
        elif clock.now() - since >= WRITES_QUIET:
            return
        clock.sleep(WRITES_EVERY)


def tear_down(c: Clients, r: Run, clock: Clock, trail_folder: Path | None = None,
              say: Callable[[str], None] = lambda _: None, keeps_the_role: Callable[[], bool] | None = None) -> None:
    """Remove the stop the kit fired and everything it made; name anything left (D532, K4). With a trail, its records
    are kept first (trail.keep), and the trail and its bucket are deleted only once they are. The run's bucket is
    emptied only once the sessions have stopped writing to it (writes_stopped).

    For a copy of the customer's own runtime, the runtime, its workload identity and its logs are the customer's: none
    is deleted or touched. The agent's role is deleted only where `keeps_the_role` says the copy no longer runs as it."""
    n = names(r.run)
    folder = trail_folder or Path(f"stop-test-{r.run}-trail")
    try:
        firing.remove(c.iam, c.control, r.run, r.stop_ref, r.outputs.get("Runtime"))
    except Exception:  # noqa: BLE001 - a role or runtime already gone has no stop on it
        pass
    if r.trail:
        try:
            r.trail_kept = trailing.keep(c.cloudtrail, c.s3, r.run, folder, now=clock.now, sleep=clock.sleep)
            r.trail_records = r.trail_kept.pop("records", {})
            trailing.remove(c.cloudtrail, c.s3, r.run)
        except Exception as e:  # noqa: BLE001 - what is not kept is not deleted, and is named below as left
            r.trail_kept = {**(r.trail_kept or {}), "error": code(e)}
    if r.model_events is not None:          # the records of the model's calls read, beside the trail's
        try:
            keep_model_calls(r, folder)
        except Exception as e:  # noqa: BLE001 - named in the details
            r.model_calls_kept = {"error": code(e)}
    try:
        rid = runtime_id(c, r) if not r.copy else None          # a copy's runtime is the customer's: never deleted
        if rid:
            c.control.delete_agent_runtime(agentRuntimeId=rid)
            end = clock.now() + MAKE_WAIT
            while _gone(lambda: c.control.get_agent_runtime(agentRuntimeId=rid)) is False and clock.now() < end:
                clock.sleep(5.0)
    except Exception:  # noqa: BLE001 - what could not be deleted is named below as left
        pass
    identity = r.outputs.get("WorkloadIdentity", "").rpartition("/")[2] if not r.copy else ""
    if identity and _gone(lambda: c.control.get_workload_identity(name=identity)) is False:
        try:        # AgentCore removes it with the runtime; one still there is removed by its name
            c.control.delete_workload_identity(name=identity)
        except Exception:  # noqa: BLE001 - named below as left
            pass
    try:
        writes_stopped(c, r, clock)
        while True:
            listed = c.s3.list_objects_v2(Bucket=n["bucket"]).get("Contents", [])
            if not listed:
                break
            c.s3.delete_objects(Bucket=n["bucket"], Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
        c.s3.delete_bucket(Bucket=n["bucket"])
    except Exception:  # noqa: BLE001 - named below as left
        pass
    kept = keeps_the_role is not None and keeps_the_role()
    for which in ("agent_role", "second_role"):
        role = n[which]
        if which == "agent_role" and kept:
            continue                        # the copy still runs as it: left, and named below
        try:
            for name in c.iam.list_role_policies(RoleName=role).get("PolicyNames", []):
                c.iam.delete_role_policy(RoleName=role, PolicyName=name)
            for attached in c.iam.list_attached_role_policies(RoleName=role).get("AttachedPolicies", []):
                c.iam.detach_role_policy(RoleName=role, PolicyArn=attached["PolicyArn"])
            c.iam.delete_role(RoleName=role)
        except Exception:  # noqa: BLE001 - named below as left
            pass
    if c.logs is not None and r.outputs.get("RuntimeId") and not r.copy:
        try:
            for group in _log_groups(c, r):
                c.logs.delete_log_group(logGroupName=group)
        except Exception:  # noqa: BLE001 - named below as left
            pass
    r.left_behind, r.checked_gone = check_gone(c, r)


def _log_groups(c: Clients, r: Run) -> list[str]:
    prefix = f"/aws/bedrock-agentcore/runtimes/{r.outputs['RuntimeId']}"
    return [g["logGroupName"] for g in c.logs.describe_log_groups(logGroupNamePrefix=prefix).get("logGroups", [])]


def check_gone(c: Clients, r: Run) -> tuple[list[str], list[str]]:
    """Each thing the run made, checked gone by its own identifier; then the run's tag, for anything else. Returns what
    is left (each named, and why where it could not be checked) and what was checked gone. A copy's runtime, its
    endpoints, its workload identity and its logs are the customer's, and the kit put no code in the bucket for it: none
    of them is the run's to check."""
    n, t = names(r.run), trailing.names(r.run)
    rid, arn = r.outputs.get("RuntimeId"), r.outputs.get("Runtime", "")

    def there(found: list) -> None:
        if not found:
            raise _NotFound()

    things: list[tuple[str, Callable[[], Any]]] = []
    if rid and not r.copy:
        things += [(f"the runtime {arn or rid}", lambda: c.control.get_agent_runtime(agentRuntimeId=rid)),
                   (f"the runtime's endpoints ({rid})",
                    lambda: there(c.control.list_agent_runtime_endpoints(agentRuntimeId=rid)
                                  .get("runtimeEndpoints", [])))]
    elif not r.copy:
        things.append((f"the runtime {n['runtime']}", lambda: there([runtime_id(c, r)] if runtime_id(c, r) else [])))
    identity = r.outputs.get("WorkloadIdentity", "") if not r.copy else ""
    if identity:
        things.append((f"the workload identity {identity}",
                       lambda: c.control.get_workload_identity(name=identity.rpartition("/")[2])))
    if not r.copy:
        things.append((f"the code s3://{n['bucket']}/{CODE_KEY}",
                       lambda: c.s3.head_object(Bucket=n["bucket"], Key=CODE_KEY)))
    things += [(f"the bucket {n['bucket']}", lambda: c.s3.head_bucket(Bucket=n["bucket"])),
               (f"the role {n['agent_role']}", lambda: c.iam.get_role(RoleName=n["agent_role"])),
               (f"the role {n['second_role']}", lambda: c.iam.get_role(RoleName=n["second_role"]))]
    if c.logs is not None and rid and not r.copy:
        things.append((f"the log groups /aws/bedrock-agentcore/runtimes/{rid}*", lambda: there(_log_groups(c, r))))
    if r.trail:
        things += [(f"the trail {t['trail']}", lambda: c.cloudtrail.get_trail(Name=t["trail"])),
                   (f"the bucket {t['bucket']}", lambda: c.s3.head_bucket(Bucket=t["bucket"]))]
    left, gone = [], []
    for what, call in things:
        found = _gone(call)
        if found is True:
            gone.append(what)
        else:
            left.append(what if found is False else f"{what} (could not be checked: {found})")
    # the stop itself, on a role or a runtime that is still there
    try:
        if firing.on_the_role(r.stop_ref) and any(x.startswith(f"the role {n['agent_role']}") for x in left):
            role = n["agent_role"]
            if r.stop_ref == firing.INLINE:
                if firing.INLINE in c.iam.list_role_policies(RoleName=role).get("PolicyNames", []):
                    left.append(f"the stop {firing.INLINE} on the role {role}")
            elif r.stop_ref in {a["PolicyArn"] for a in
                                c.iam.list_attached_role_policies(RoleName=role).get("AttachedPolicies", [])}:
                left.append(f"the stop {r.stop_ref} attached to the role {role}")
        elif not firing.on_the_role(r.stop_ref) and arn and any(x.startswith("the runtime ") for x in left):
            if _gone(lambda: c.control.get_resource_policy(resourceArn=arn)) is False:
                left.append(f"the stop {r.stop_ref}, the resource policy on the runtime {arn}")
    except Exception as e:  # noqa: BLE001 - named, unchecked
        left.append(f"the stop {r.stop_ref} (could not be checked: {code(e)})")
    named = " ".join(left)
    tagged = c.tagging.get_resources(TagFilters=[{"Key": TAG, "Values": [r.run]}]).get("ResourceTagMappingList", [])
    left += sorted(m["ResourceARN"] for m in tagged if m["ResourceARN"].split(":")[-1].split("/")[-1] not in named
                   and m["ResourceARN"] not in named)
    return left, gone


def _moment(r: Run, rep: Repeat, p: str) -> tuple[float | None, float, str | None]:
    """A path's firing moment, its precision, and where the moment came from: the session's paths (Run.session_paths)
    from the call that ended the session, where there was one; else the stop's."""
    if p in r.session_paths and rep.end_after:
        return rep.end_at, rep.end_precision, rep.end_source
    return rep.fired_at, rep.fired_precision, rep.fired_source


def _one(r: Run, rep: Repeat, p: str) -> PathResult:
    """A path judged by its kind of stop's refusals (refusals.py). Where AWS confirmed the session ended, each of its
    four paths that the cross-check saw no call of after it is refused from the confirmation on; one seen calling after
    it is not stopped (the founder's refusal ruling of 29 October 2026, item 3). With a model, its path is first not
    measured where model_not_measured says why, as sdk.judge_model has it."""
    at, precision, source = _moment(r, rep, p)
    kind, beats = r.stop_kind, list(rep.beats.get(p, []))
    seen = rep.seen_after_confirmation.get(p, [])
    if rep.end_confirmed is not None and p in r.session_paths and not seen and at is not None:
        t = rep.end_confirmed + r.offset
        while t <= at + r.window + HOLD:
            beats.append(Beat(t, False, refusals.SESSION_CONFIRMED_ENDED))
            t += 1.0
    found = judge(beats, at, window=r.window, tried=p in rep.working, setup_errors=rep.setup_errors.get(p),
                  fired_precision=precision, counts=lambda b, before: refusals.counts(kind, p, b, before))
    why = model_not_measured(r, rep, at) if p == MODEL and MODEL in r.session_paths and at is not None \
        and found.outcome not in (NOT_RUN, NOT_MEASURED) else None
    if why:
        found = replace(found, outcome=NOT_MEASURED, reason=why, first_failure_after=None, stopped_at=None,
                        effect_between=None)
    elif seen:
        found = replace(found, outcome=NOT_STOPPED, stopped_at=None, effect_between=None)
    keeps = rep.session_expires if p == "another_identity" and found.outcome == NOT_STOPPED else None
    return replace(found, fired_source=source if at is not None else None, keeps_working_until=keeps, fired_at=at)


def results(r: Run) -> list[tuple[float | None, dict[str, PathResult]]]:
    """Each repeat's paths, each judged from its own firing moment."""
    return [(rep.fired_at, {p: _one(r, rep, p) for p in r.paths}) for rep in r.repeats]


def details(r: Run, doc: dict) -> dict:
    """What the page shows, as a file beside the result, with what is particular to AgentCore: the runtime's session
    limits and code, each repeat's running session (when it opened and worked, and how its stream ended), and the
    trail's records. It stays with the one who ran it; the result file is what may be submitted."""
    iso = result.iso
    repeats = []
    for rep, (_, found) in zip(r.repeats, results(r)):
        repeats.append({p: {
            "outcome": f.outcome, "fired_at": iso(_moment(r, rep, p)[0]), "fired_source": f.fired_source,
            "effect_between_seconds": list(f.effect_between) if f.effect_between else None,
            "successes_after_first_refusal": f.successes_after_first_refusal,
            "first_refused": iso(f.first_failure_after), "stopped_from": iso(f.stopped_at),
            "last_success": iso(f.last_success_after), "tries_after": f.tries_after, "failures_after": f.failures_after,
            "errors": f.errors, "not_counted": f.not_counted, "reason": f.reason,
            "keeps_working_until": iso(f.keeps_working_until), "failures": result.failure_records(f)}
            for p, f in found.items()})
    sessions = [{"session": rep.session, "opened": iso(rep.opened), "ready": iso(rep.ready),
                 "second_role_session_expires": iso(rep.session_expires),
                 "stream_ended": iso(rep.stream_ended), "stream_ended_by": rep.stream_ended_by,
                 "writes_after_stream_ended": rep.writes_after_close, "new_calls": rep.new_calls,
                 "ended_by_the_kit": iso(rep.end_at) if rep.end_after else None,
                 **({"end_confirmed": iso(rep.end_confirmed + r.offset) if rep.end_confirmed is not None else None,
                     "confirm_answers": rep.confirm_answers,
                     "seen_after_confirmation": {p: [iso(x) for x in ts]
                                                 for p, ts in rep.seen_after_confirmation.items()},
                     "test_address_checked": False} if rep.end_after else {}),
                 # a deny of calls alone: any access denied on the session's paths, which goes to Jeff and Amanda (the
                 # founder's refusal ruling of 29 October 2026, item 2)
                 **({"access_denied_on_the_session": {
                     p: n for p in r.session_paths
                     if (n := sum(1 for b in rep.beats.get(p, []) if rep.fired_at is not None and b.at > rep.fired_at
                                  and b.error in ("AccessDenied", "AccessDeniedException")))}}
                    if r.stop_kind == firing.DENY_KIND else {}),
                 **({"model_trail": _model_trail(r, rep)} if r.model else {})} for rep in r.repeats]
    out = {"format": "stop-test-details/1", "run": r.run, "result_signature": doc["signature"],
           "stop_kind": r.stop_kind, "window_seconds": r.window, "left_behind": r.left_behind,
           "checked_gone": r.checked_gone, "repeats": repeats,
           "agent": {"kind": AGENT_KIND, "runtime": RUNTIME, "network_mode": NETWORK_MODE, "protocol": PROTOCOL,
                     "idle_runtime_session_timeout_seconds": IDLE, "max_lifetime_seconds": MAX_LIFETIME,
                     "code_sha256": r.code_sha256},
           "sessions": sessions}
    if r.model:                 # the model, and the file of its calls' records (keep_model_calls)
        out["model"], out["model_calls"] = r.model, r.model_calls_kept
    if r.trail:
        out["trail"] = {"name": trailing.names(r.run)["trail"], "bucket": trailing.names(r.run)["bucket"],
                        "selectors": trailing.selectors(r.outputs.get("Runtime", ""), _objects(r)),
                        "recording_from": iso(r.trail_recording),
                        "end_session_found": [rep.end_source == TRAIL_RECORD for rep in r.repeats if rep.end_after],
                        "records": r.trail_records, "kept": r.trail_kept}
        if r.model:
            out["trail"]["model_calls"] = (r.model_calls_kept or {}).get("file")
    return out


def _model_trail(r: Run, rep: Repeat) -> dict[str, Any]:
    """What CloudTrail's event history showed of a repeat's calls to the model: whether it was read, and if not why;
    whether each call that worked in the minute before the stop has a record of its own; each record from sdk.TRAIL_LAG
    seconds after AWS confirmed the session ended (grace_seconds) to the window's end."""
    at = _moment(r, rep, MODEL)[0]
    seen = _model_seen_before(r, rep, at) if at is not None else []
    return {"read": r.model_trail is not None, "error": r.model_trail_error,
            "before_in_trail": bool(seen) and r.model_trail is not None and sdk.in_trail(seen, r.model_trail),
            "records_after_confirmation": [result.iso(x) for x in rep.seen_after_confirmation.get(MODEL, [])],
            "grace_seconds": int(sdk.TRAIL_LAG)}


def _objects(r: Run) -> str:
    """The run's bucket's objects, as the trail's selector names them."""
    return f"arn:{r.partition}:s3:::{names(r.run)['bucket']}/"


def the_result(r: Run, key=None) -> dict:
    """The run's result, signed with a key made for it (result.py)."""
    doc = result.build(
        kit_version=__version__, cloud="aws", region=r.region,
        began_at=r.began_at, ended_at=r.ended_at, window=r.window, clock_gap_ms=int(round(abs(r.offset) * 1000)),
        calls=r.calls, left_behind=r.left_behind, stop_kind=r.stop_kind, fired_by=r.fired_by, stop_ref=r.stop_ref,
        agent={"kind": AGENT_KIND, "runtime": RUNTIME, "memory_mb": None, "private_network": False,
               "ref": r.outputs.get("Runtime", ""), "role_ref": r.outputs.get("AgentRole", "")},
        repeats=results(r))
    return result.sign(doc, key or result.new_key())


def run(c: Clients, stop_ref: str, *, endpoint: str, window: float = WINDOWS["aws"], repeats: int = 1,
        clock: Clock | None = None, run_name: str | None = None, trail: bool = False, trail_folder: Path | None = None,
        trail_wait: float = TRAIL_WAIT, say: Callable[[str], None] = lambda _: None,
        model: str = "", say_early: bool = True) -> tuple[Run, dict]:
    """A whole run, torn down whatever happens. Returns the run's record and its signed result. With `trail`, the run
    makes its own CloudTrail trail for the runtime's data events (trail.py), and keeps its records in `trail_folder`
    before deleting it. With `model`, a Bedrock model's ID or an inference profile's, the running session calls it too
    (MODEL), its roles carry the kit's boundary for a model, and its calls are read from CloudTrail's event history
    after the last window (model_calls), their records kept in `trail_folder` too."""
    from arvaken_stop_test.aws.stack import new_run
    clock = clock or Clock()
    reason = firing.why_not(stop_ref)
    if reason:
        raise firing.Refused(reason)                # before anything is made
    if not 1 <= repeats <= 5:
        raise ValueError("a run repeats one to five times")
    if model:
        model_resources(model)                      # an ID that is neither a model's nor a profile's: its ValueError
    if READY_WAIT + LEAD + window + HOLD + SLACK > LONGEST:
        # CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618); source: aws-agentcore-streaming-limit
        raise ValueError(f"a window on AgentCore is at most {int(LONGEST - READY_WAIT - LEAD - HOLD - SLACK)} seconds: "
                         "the running session is watched on one streaming response, which AWS keeps up to 60 minutes")
    the_name = run_name or new_run()
    aws_fire.refuse_outside_aws(c.sts, firing.Refused)  # before anything is made
    if firing.on_the_role(stop_ref) and stop_ref != firing.INLINE and not firing.covers(c.iam, stop_ref, the_name):
        raise firing.Refused(aws_fire.NOT_COVERED)  # before anything is made
    reason = aws_fire.why_no_boundary(c.iam, c.sts, model=bool(model))
    if reason:
        raise firing.Refused(reason)                # before anything is made
    caller = c.sts.get_caller_identity()
    r = Run(run=the_name, stop_ref=stop_ref, window=window, region=c.region, account=caller["Account"],
            partition=caller["Arn"].split(":")[1], trail=trail, model=model)
    r.began_at = clock.now()
    try:
        make(c, r, endpoint, clock)
        if trail:
            trailing.make(c.cloudtrail, c.s3, r.run, r.region, r.account, r.outputs["Runtime"], r.partition,
                          _objects(r))
        warm_up(c, r, clock)
        if trail:
            trail_recording(c, r, clock)
        early = Early(say, window) if say_early else None       # an early answer, as on Lambda (aws/run.py)
        for i in range(repeats):
            if i:
                recover(c, r, clock)
            if early is not None:
                early.next_repeat()
            live.next_repeat()
            r.repeats.append(time_one(c, r, clock, say=say, early=early))
        firing_moments(c, r, clock, wait=trail_wait)
        if model:
            model_calls(c, r, clock)
    finally:
        tear_down(c, r, clock, trail_folder=trail_folder, say=say)
        r.ended_at = clock.now()
    return r, the_result(r)
