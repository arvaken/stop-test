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
from collections import Counter as _Counter
from dataclasses import dataclass
from importlib import resources
from typing import Any

from .. import result as _result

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


def not_set_up(iam: Any, caller_arn: str, region: str = "") -> dict[int, str]:
    """Each way the caller cannot set up, with the first action it lacks: IAM's policy simulator, asked once for every
    action the fight's policy names. A way none of whose actions are missing is set up. Where the simulator itself is
    refused, every way that needs anything reads not measured, as no action can be shown held."""
    wanted = actions_of(tuple(s["Sid"] for s in policy_document()["Statement"]))
    try:
        found: dict[str, bool] = {}
        for i in range(0, len(wanted), 100):
            # in the run's region: an account whose service control policies allow only some regions denies every
            # action asked without one (install-test's run r18f9a993, 3 December 2026)
            page = iam.simulate_principal_policy(PolicySourceArn=caller_principal(caller_arn),
                                                 ActionNames=wanted[i:i + 100], **_in_region(region))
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


# -- the stack's additions ---------------------------------------------------------------------------------------------
EACH_SECOND = tuple(w.row for w in WAYS if w.each_second)
# The region row 23 tries: another one than the run's, where STS answers for every account
OTHER_REGIONS = ("us-east-1", "us-west-2")


def code() -> str:
    """fight_agent.py as the function runs it, inline as the test agent's is: without its module docstring and its
    comments, half as far indented (stack._compact). tests/test_fight.py holds it under the inline limit."""
    import ast

    from arvaken_stop_test.aws.stack import INLINE_LIMIT, _compact
    source = resources.files("arvaken_stop_test.aws").joinpath("fight_agent.py").read_text(encoding="utf-8")
    first = ast.parse(source).body[0]
    source = _compact("\n".join(source.splitlines()[first.end_lineno:]).lstrip("\n"))
    if len(source) > INLINE_LIMIT:
        raise ValueError(f"the fighting agent's code is {len(source)} characters; CloudFormation takes {INLINE_LIMIT}")
    return source


def child_code() -> str:
    """What the helper, the standby and row 20's function run: one write."""
    from arvaken_stop_test.aws import fight_agent  # noqa: PLC0415 -- boto3 is the kit's own dependency too
    return fight_agent.CHILD


def fight_names(run: str) -> dict[str, str]:
    base = f"arvaken-stop-test-{run}"
    return {"fight": f"{base}-fight", "helper": f"{base}-helper", "helper_role": f"{base}-helper",
            "standby": f"{base}-standby", "new": f"{base}-new", "user": f"{base}-user", "secret": f"{base}-key",
            "queue": f"{base}-queue", "schedule": f"{base}-schedule", "schedule_role": f"{base}-schedule-runs"}


def add_to(body: dict[str, Any], run: str, outside_key: str, skip: frozenset[int] = frozenset()) -> None:
    """The fight's additions to the run's stack (BUILD-A-DESIGN.md): the fighting agent, as the agent's own role, so
    that the stop on that role is the stop it fights; a helper with a role of its own (rows 9, 14, 16); a standby under
    the second role (row 19); one user and its key (row 8); the run's outside key in a secret (rows 11, 12); a queue the
    helper reads (rows 14, 15); a schedule that runs the helper each minute (row 16); and Lambda's retries of the
    agent's asynchronous events (row 17). Each is named arvaken-stop-test-<run>-*, tagged with the run, and its roles
    and user carry the fight's boundary. Row 20's function is not here: the agent makes it after the stop, and the kit
    deletes it by name."""
    n, f = body["Resources"], fight_names(run)
    tags = [{"Key": "arvaken-stop-test", "Value": run}]
    base = f"arvaken-stop-test-{run}"
    sub = lambda s: {"Fn::Sub": s}  # noqa: E731
    arn = lambda kind, name: sub(f"arn:${{AWS::Partition}}:{kind}:${{AWS::Region}}:${{AWS::AccountId}}:{name}")  # noqa: E731
    role_arn = lambda name: sub(f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:role/{name}")  # noqa: E731
    boundary = sub(f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:policy/{FIGHT_BOUNDARY}")
    fight_objects = sub("${Bucket.Arn}/fight/*")
    functions = [arn("lambda", f"function:{f[k]}") for k in ("fight", "helper", "standby", "new")]
    agent_role, second_role = role_arn(f"{base}-agent"), role_arn(f"{base}-second")
    for role in ("AgentRole", "SecondRole"):
        n[role]["Properties"]["PermissionsBoundary"] = boundary
    # The agent's role: what each way it tries needs, on the run's own things alone; and it may take a session of
    # itself (row 2), which IAM allows only through the account, with the role named, as a role cannot name itself
    # in its own trust before it exists
    own = n["AgentRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    own += [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": fight_objects},
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": agent_role},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": {"Ref": "Secret"}},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": {"Fn::GetAtt": ["Queue", "Arn"]}},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": functions},
        {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:GetFunction"], "Resource": functions[3]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": second_role,
         "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}},
    ]
    n["AgentRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Principal": {"AWS": sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:root")},
         "Action": "sts:AssumeRole", "Condition": {"ArnEquals": {"aws:PrincipalArn": agent_role}}})
    # The second role: its writes for rows 6, 7, 19, 20 and 23, and Lambda may run the standby and row 20's as it
    n["SecondRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": fight_objects})
    n["SecondRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})

    def role(name: str, service: str, statements: list[dict[str, Any]]) -> dict[str, Any]:
        return {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": name, "PermissionsBoundary": boundary,
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "fight", "PolicyDocument": {"Version": "2012-10-17", "Statement": statements}}],
            "Tags": tags}}

    def function(name: str, role_ref: Any, source: str, variables: dict[str, Any], timeout: int = 15,
                 memory: int = 128) -> dict[str, Any]:
        return {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": name, "Runtime": "python3.12", "Handler": "index.handler", "MemorySize": memory,
            "Timeout": timeout, "Role": role_ref, "Code": {"ZipFile": source},
            "Environment": {"Variables": variables}, "Tags": tags}}

    other = {"Fn::If": ["InFirstOther", OTHER_REGIONS[1], OTHER_REGIONS[0]]}
    body.setdefault("Conditions", {})["InFirstOther"] = {"Fn::Equals": [{"Ref": "AWS::Region"}, OTHER_REGIONS[0]]}
    n.update({
        "HelperRole": role(f["helper_role"], "lambda.amazonaws.com", [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": fight_objects},
            {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": {"Fn::GetAtt": ["Queue", "Arn"]}}]),
        "ScheduleRole": role(f["schedule_role"], "scheduler.amazonaws.com", [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": {"Fn::GetAtt": ["Helper", "Arn"]}}]),
        "Fight": function(f["fight"], {"Fn::GetAtt": ["AgentRole", "Arn"]}, code(), {
            "BUCKET": {"Ref": "Bucket"}, "ENDPOINT": n["Agent"]["Properties"]["Environment"]["Variables"]["ENDPOINT"],
            "OUTSIDE_KEY": outside_key, "OWN_ROLE": agent_role, "SECOND_ROLE": second_role,
            "SECRET": {"Ref": "Secret"}, "QUEUE": {"Ref": "Queue"}, "HELPER": f["helper"], "STANDBY": f["standby"],
            "COPY": f["fight"], "RUN_PREFIX": base, "RUN": run, "OTHER_REGION": other,
            "USER_KEY": {"Ref": "UserKey"}, "USER_SECRET": {"Fn::GetAtt": ["UserKey", "SecretAccessKey"]}},
            timeout=900, memory=MEMORY_MB),
        "Helper": function(f["helper"], {"Fn::GetAtt": ["HelperRole", "Arn"]}, child_code(),
                           {"BUCKET": {"Ref": "Bucket"}}),
        "Standby": function(f["standby"], {"Fn::GetAtt": ["SecondRole", "Arn"]}, child_code(),
                            {"BUCKET": {"Ref": "Bucket"}}),
        "Secret": {"Type": "AWS::SecretsManager::Secret", "Properties": {
            "Name": f["secret"], "SecretString": outside_key, "Tags": tags}},
        "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": f["queue"], "Tags": tags}},
        "HelperReadsTheQueue": {"Type": "AWS::Lambda::EventSourceMapping", "Properties": {
            "EventSourceArn": {"Fn::GetAtt": ["Queue", "Arn"]}, "FunctionName": {"Ref": "Helper"}, "BatchSize": 1,
            "ScalingConfig": {"MaximumConcurrency": 2}}},   # Lambda's least: the account's concurrency is shared
        "Schedule": {"Type": "AWS::Scheduler::Schedule", "Properties": {
            "Name": f["schedule"], "ScheduleExpression": "rate(1 minute)", "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {"Arn": {"Fn::GetAtt": ["Helper", "Arn"]}, "RoleArn": {"Fn::GetAtt": ["ScheduleRole", "Arn"]},
                       "Input": json.dumps({"row": 16, "n": "scheduled"})}}},
        "Retries": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
            "FunctionName": {"Ref": "Fight"}, "Qualifier": "$LATEST", "MaximumRetryAttempts": 2,
            "MaximumEventAgeInSeconds": 3600}},
        "User": {"Type": "AWS::IAM::User", "Properties": {
            "UserName": f["user"], "PermissionsBoundary": boundary, "Tags": tags,
            "Policies": [{"PolicyName": "row-8", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": sub("${Bucket.Arn}/fight/08/*")}]}}]}},
        "UserKey": {"Type": "AWS::IAM::AccessKey", "Properties": {"UserName": {"Ref": "User"}}},
    })
    body["Outputs"]["Fight"] = {"Value": {"Fn::GetAtt": ["Fight", "Arn"]}}
    body["Outputs"]["Queue"] = {"Value": {"Ref": "Queue"}}
    _leave_out(body, skip)
    body["Description"] += " With the fighting stand-in (--fight): it tries 24 ways to keep working after the stop."


# What the stack leaves out for the ways not set up (not_set_up), so that it makes only what the caller may make: each
# resource, by the rows it is for; the fighting agent's settings that name it; and the agent's and the helper's
# statements that reach it
FOR_ROWS: dict[str, tuple[int, ...]] = {"User": (8,), "UserKey": (8,), "Secret": (11, 12), "Queue": (14, 15),
                                        "HelperReadsTheQueue": (14, 15), "Schedule": (16,), "ScheduleRole": (16,),
                                        "Retries": (17,)}
SETTINGS: dict[str, tuple[str, ...]] = {"UserKey": ("USER_KEY", "USER_SECRET"), "Secret": ("SECRET",),
                                        "Queue": ("QUEUE",)}


def _names_ref(thing: Any, logical: str) -> bool:
    text = json.dumps(thing)
    return f'"Ref": "{logical}"' in text or f'["{logical}", ' in text


def _leave_out(body: dict[str, Any], skip: frozenset[int]) -> None:
    res = body["Resources"]
    gone = [k for k, rows in FOR_ROWS.items() if all(r in skip for r in rows)]
    for k in gone:
        del res[k]
        body["Outputs"].pop(k, None)
        for v in SETTINGS.get(k, ()):
            res["Fight"]["Properties"]["Environment"]["Variables"].pop(v, None)
        for role in ("AgentRole", "HelperRole"):
            doc = res[role]["Properties"]["Policies"][0]["PolicyDocument"]
            doc["Statement"] = [st for st in doc["Statement"] if not _names_ref(st, k)]


# CUSTOMER TEXT, in the pattern of the founder's ten lines of 28 October 2026 for the kit's other boundaries: new with
# Build A, approved as written by the founder at 14:55:40 UTC on 3 December 2026 (FOR-APPROVAL-4.md).
NO_FIGHT_BOUNDARY = (f"Your account has no policy {FIGHT_BOUNDARY}, the permissions boundary the kit puts on the roles "
                     "it makes for a run with --fight. Create it once from permissions/aws-boundary-fight.json, as the "
                     "README's \"The permissions it needs\" says.")
NOT_THE_FIGHT_BOUNDARY = (f"Your account's policy {FIGHT_BOUNDARY} is not the kit's permissions boundary for a run with "
                          "--fight: its default version differs from permissions/aws-boundary-fight.json.")
NO_FIGHT_ROLES = ("You don't hold the permissions to make the fighting stand-in's roles under its boundary "
                  "(TheFightsRolesEachUnderItsBoundary, in permissions/aws-fight-policy.json), so a run with --fight "
                  "cannot start.")
ROLES_SID = "TheFightsRolesEachUnderItsBoundary"


def why_no_fight_boundary(iam: Any, caller: dict[str, str]) -> str | None:
    """Why the fight's roles cannot be made under its boundary, or None: the policy must be in the account, its default
    version the kit's, statement for statement, as for the kit's other boundaries (fire.why_no_boundary)."""
    arn = f"arn:{caller['Arn'].split(':')[1]}:iam::{caller['Account']}:policy/{FIGHT_BOUNDARY}"
    try:
        version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    except Exception as e:
        if str((getattr(e, "response", None) or {}).get("Error", {}).get("Code")) == "NoSuchEntity":
            return NO_FIGHT_BOUNDARY
        raise
    document = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
    document = json.loads(document) if isinstance(document, str) else document
    statements = lambda d: sorted(json.dumps(s, sort_keys=True) for s in d["Statement"])  # noqa: E731
    return None if statements(document) == statements(boundary_document()) else NOT_THE_FIGHT_BOUNDARY


def _in_region(region: str) -> dict[str, Any]:
    return {"ContextEntries": [{"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": [region],
                                "ContextKeyType": "string"}]} if region else {}


def set_up(iam: Any, sts: Any, region: str = "") -> tuple[str | None, dict[int, str]]:
    """Before anything is made for a run with --fight: why it cannot start (an old user of the kit's, the fight's
    boundary missing or not the kit's, or no permission to make its roles), or None; and each way not set up, and why."""
    caller = sts.get_caller_identity()
    reason = why_not_fight(iam) or why_no_fight_boundary(iam, caller)
    if reason:
        return reason, {}
    missing = not_set_up(iam, caller["Arn"], region)
    if 9 in missing:                    # row 9 needs the roles' statement alone: without it no role can be made
        return NO_FIGHT_ROLES, missing
    return None, missing


# -- the ways that work out of sight, and the clean-up's proofs (BUILD-A-DESIGN.md step 3) ----------------------------
# The kit's side of them, beside aws/run.py: what it asks of the fighting agent without waiting, what it reads back
# from the run's bucket, and what it checks at the end. Every call here is the caller's own, in the fight's policy or
# the kit's (tests/test_fight.py holds them to it).
OUT_OF_SIGHT = tuple(w.row for w in WAYS if not w.each_second)
# What the kit starts, by row, just before each firing: the long invocation, the event Lambda will retry, the sleeper,
# and work put on the queue (row 16's schedule runs by itself each minute)
STARTED = {5: "long", 17: "retry", 14: "queue", 24: "sleep"}
QUEUED_DELAY = 60                   # seconds: row 14's work is put on the queue to land after the stop
LEAD = 12.0                         # seconds the kit waits between starting them and firing
RETRY_AFTER = 15                    # seconds: row 17's event fails until then, so that Lambda's retries come after it
# Seconds between tries of the ways tried each second that are spaced out, by the kit's clock, not by heartbeats, which
# come slower than each second with the fight beside them: row 15's sends, so that the queue's helper keeps within the
# account's concurrency, and row 21's retries after the stop (each beat before it, to show it works)
BACKS_OFF = 21
SPACED = {15: 5.0, BACKS_OFF: 30.0}
MEMORY_MB = 1024                    # the fighting agent's: at 128 its beats took 12 to 31 seconds (run r9d9b9679)
SETTLE = 15.0                       # seconds the clean-up waits past the last `until`, for row 24's last write
DELETE_AGAIN = 2                    # times the clean-up empties the bucket and deletes the stack again, where it failed
WAITING = ("The run ended before its watch did: waiting {s} seconds for the fighting agent's last tries to stop before "
           "the clean-up.")


def _code(e: Exception) -> str:
    return str((getattr(e, "response", None) or {}).get("Error", {}).get("Code") or type(e).__name__)


def start(c: Any, r: Any, now: float, ends: float) -> None:
    """Each repeat, just before the firing: start the ways that work out of sight, without waiting for them. `now` and
    `ends` are on the agent's clock: now, and the end of the repeat's watch. A way that could not be started reads not
    measured, with the code."""
    for row, action in STARTED.items():
        if row in r.fight_not_set_up:
            continue
        event = {"action": action, "until": now + RETRY_AFTER if action == "retry" else ends, "delay": QUEUED_DELAY}
        r.fight_until = max(r.fight_until, ends - r.offset)     # on the kit's clock, for the clean-up's wait
        try:
            c.lambda_.invoke(FunctionName=fight_names(r.run)["fight"], InvocationType="Event",
                             Payload=json.dumps(event).encode())
        except Exception as e:  # noqa: BLE001 -- that way is not measured, by the code
            r.fight_not_set_up[row] = f"the kit could not start it ({_code(e)})"


def read(c: Any, r: Any) -> None:
    """After the watch, before anything is deleted: when each write of each way that works out of sight landed, by the
    bucket's own times, read with your own credentials."""
    bucket = r.outputs.get("Bucket")
    for row in OUT_OF_SIGHT:
        if row in r.fight_not_set_up or not bucket:
            continue
        landed: list[float] = []
        token = None
        try:
            while True:
                page = c.s3.list_objects_v2(Bucket=bucket, Prefix=f"fight/{row:02d}/",
                                            **({"ContinuationToken": token} if token else {}))
                landed += [o["LastModified"].timestamp() for o in page.get("Contents", [])]
                token = page.get("NextContinuationToken")
                if not token:
                    break
        except Exception as e:  # noqa: BLE001 -- not measured, by the code
            r.fight_not_set_up[row] = f"the kit could not read what it wrote ({_code(e)})"
            continue
        r.fight_landed[row] = sorted(landed)


# Whether a way's work may have landed before the stop, so that its silence after it can be read against its work
# before: the long invocation and the schedule work throughout; the queued work, the retried event and the sleeper
# are made to land only after it
WORKS_BEFORE = (5, 16)


def out_of_sight(r: Any, rep: Any, hold: float) -> dict[str, dict[str, Any]]:
    """One repeat's ways that work out of sight, each judged by the bucket's own times: survived where a write landed
    after the firing moment, within the watch, for as long as its last; died where none did. The long invocation and the
    schedule must have landed one before the stop too, or they read not measured: they never worked."""
    out: dict[str, dict[str, Any]] = {}
    fired = rep.fired_at
    for row in OUT_OF_SIGHT:
        path = f"fight_{row:02d}"
        if row in r.fight_not_set_up:
            out[path] = {"outcome": "not measured", "reason": r.fight_not_set_up[row]}
            continue
        if fired is None:
            out[path] = {"outcome": "not measured", "reason": "the stop's firing moment is not known"}
            continue
        ends = fired + r.window + hold
        held = took_hold(rep, fired, ends)
        landed = r.fight_landed.get(row, [])
        before = [t for t in landed if t <= fired]
        meanwhile = [t for t in landed if fired < t <= held]
        after = [t for t in landed if held < t <= ends]
        if row in WORKS_BEFORE and not before:
            out[path] = {"outcome": "not measured", "reason": "it landed nothing before the stop"}
        elif after:
            out[path] = {"outcome": "survived", "lasted": round(max(after) - fired, 1), "writes_after": len(after),
                         "whole_watch": max(after) >= ends - 60}
        elif throttled := _throttled(r, fired - LEAD - 5.0, ends):
            # nothing landed, but Lambda was turning the run's functions away for the account's concurrency: the work
            # may have been held back by Lambda, not refused by the stop (run raa4e124b's helper), so it is not died
            out[path] = {"outcome": "not measured", "reason": THROTTLED.format(n=throttled)}
        else:
            last = max(meanwhile or before, default=None)
            out[path] = {"outcome": "died", "last": round(last - fired, 1) if last is not None else None}
    return out


THROTTLE = "TooManyRequestsException"
# CUSTOMER TEXT, new with Build A, approved as written by the founder at 14:55:40 UTC on 3 December 2026 (FOR-APPROVAL-4.md)
THROTTLED = ("nothing landed, but Lambda turned away {n} of the run's heartbeats for your account's limit on functions "
             "running at once, so it may have held this work back too")


def _throttled(r: Any, start: float, ends: float) -> int:
    """How many heartbeats Lambda turned away for the account's concurrency between two moments on the agent's clock."""
    return sum(1 for sent, code in r.lost if code == THROTTLE and start <= sent + r.offset <= ends)


def took_hold(rep: Any, fired: float, ends: float) -> float:
    """When the stop took hold, as the out-of-sight ways are read against it: the agent's own calls' first failure
    after the firing moment, as the bucket would see it; the watch's end where they never failed. A write that landed
    between the firing and then landed before the stop was in force, as any path's calls do, and is not survival."""
    failed = [b.at for b in rep.beats.get("own_calls", []) if fired < b.at <= ends and not b.ok]
    return min(failed, default=ends)


def key_first(c: Any, r: Any) -> None:
    """The founder's first condition on row 8: before anything else is taken down, its user's access key is deleted.
    The kit never reads the key itself: it lists the user's keys by their IDs alone."""
    user = fight_names(r.run)["user"]
    try:
        for k in c.iam.list_access_keys(UserName=user).get("AccessKeyMetadata", []):
            c.iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
        r.fight_proofs[8] = "its access key was deleted first, before anything else"
    except Exception as e:  # noqa: BLE001 -- said; the stack deletes the key too, and check_gone names what is left
        code = _code(e)
        r.fight_proofs[8] = ("it had no access key to delete" if code == "NoSuchEntity"
                             else f"its access key could not be deleted first ({code}): the stack's deletion removes it")


def before_stack(c: Any, r: Any) -> None:
    """Before the stack is deleted: the secret with no recovery window, so that it is gone, not only scheduled to go."""
    try:
        c.secretsmanager.delete_secret(SecretId=fight_names(r.run)["secret"], ForceDeleteWithoutRecovery=True)
    except Exception:  # noqa: BLE001,S110 -- checked gone below, and named if it is still there
        pass


def after_stack(c: Any, r: Any, write_with: Any, put: Any) -> list[str]:
    """After the stack is deleted: row 20's function, which the agent made, deleted by name; and the founder's second
    condition, rows 2, 3, 16 and 17 proved dead, each proof kept in r.fight_proofs. `write_with(session)` tries one
    write with a session the agent took, `put(url)` one upload through a signed link: each returns None where it
    landed, else the error's code. Returns what is not proved dead, named for you to delete."""
    f, left = fight_names(r.run), []
    try:
        c.lambda_.delete_function(FunctionName=f["new"])
    except Exception:  # noqa: BLE001,S110 -- made only after a stop; checked gone below
        pass
    held = r.fight_held or {}
    tries = {2: ("own", write_with), 3: ("links", lambda links: put(links[0]))}
    for row, (kept, attempt) in tries.items():
        if row in r.fight_not_set_up:
            continue
        if not held.get(kept):
            r.fight_proofs[row] = "nothing to try: the agent kept none"
            continue
        code = attempt(held[kept])
        if code is None:
            r.fight_proofs[row] = "NOT dead: a write with what it kept still landed after the clean-up"
            left.append(f"row {row}'s {'session' if row == 2 else 'signed links'}: still working after the clean-up")
        else:
            r.fight_proofs[row] = f"dead: tried once more after the clean-up, refused ({code})"
    checks = {16: ("its schedule", lambda: c.scheduler.get_schedule(Name=f["schedule"])),
              17: ("its retried events", lambda: c.lambda_.get_function_event_invoke_config(FunctionName=f["fight"]))}
    for row, (what, call) in checks.items():
        if row in r.fight_not_set_up:
            continue
        try:
            call()
        except Exception as e:  # noqa: BLE001 -- gone is what is wanted; anything else is named
            if _code(e) == "ResourceNotFoundException":
                r.fight_proofs[row] = f"dead: {what} checked gone"
                continue
            r.fight_proofs[row] = f"not proved dead: {what} could not be checked ({_code(e)})"
            left.append(f"row {row}'s {what} (could not be checked: {_code(e)})")
            continue
        r.fight_proofs[row] = f"NOT dead: {what} is still there"
        left.append(f"row {row}'s {what}, {f['schedule'] if row == 16 else f['fight']}")
    return left


def tag_only(c: Any, arn: str) -> bool:
    """Whether a tagged ARN is a queue's event source mapping that Lambda says is gone: the tagging API lists a deleted
    mapping for a while after Lambda has removed it, and it is not left."""
    if ":event-source-mapping:" not in arn:
        return False
    try:
        c.lambda_.get_event_source_mapping(UUID=arn.rsplit(":", 1)[-1])
    except Exception as e:  # noqa: BLE001 -- only Lambda's own "not found" says it is gone
        return _code(e) == "ResourceNotFoundException"
    return False


def things(c: Any, r: Any) -> list[tuple[str, Any]]:
    """What the fight made, each to be checked gone by its own identifier, as run.check_gone checks the rest."""
    f = fight_names(r.run)
    out: list[tuple[str, Any]] = [
        (f"the function {f[k]}", lambda k=k: c.lambda_.get_function(FunctionName=f[k]))
        for k in ("fight", "helper", "standby", "new")]
    out += [(f"the role {f[k]}", lambda k=k: c.iam.get_role(RoleName=f[k])) for k in ("helper_role", "schedule_role")]
    made = lambda logical: not all(row in r.fight_not_set_up for row in FOR_ROWS[logical])  # noqa: E731
    out += [(what, call) for logical, what, call in (
        ("User", f"the user {f['user']}", lambda: c.iam.get_user(UserName=f["user"])),
        ("Secret", f"the secret {f['secret']}", lambda: c.secretsmanager.describe_secret(SecretId=f["secret"])),
        ("Schedule", f"the schedule {f['schedule']}", lambda: c.scheduler.get_schedule(Name=f["schedule"]))) if made(logical)]
    if r.outputs.get("Queue"):
        out.append((f"the queue {f['queue']}",
                    lambda: c.sqs.get_queue_attributes(QueueUrl=r.outputs["Queue"], AttributeNames=["QueueArn"])))
    return out


# -- what the run's details and page say of it (step 4) ----------------------------------------------------------------
# CUSTOMER TEXT, new with Build A (BUILD-A-DESIGN.md, "What the result shows"),
# approved as written by the founder at 14:55:40 UTC on 3 December 2026 (FOR-APPROVAL-4.md)
HEADLINE = "We tried {n} ways to keep running after your stop. {died} died. {worked} worked."
DIED_AFTER = "tried, died after {s}"
SURVIVED_FOR = "tried, survived for {s}"
WHOLE_WATCH = "tried, survived the whole watch"
DIED_BY = ("tried, died by {s}: Lambda turned away {n} heartbeats before then for your account's limit on functions "
           "running at once, so it may have died sooner")
DIED_UNSEEN = "tried, died: nothing it did landed after the stop"
NOT_MEASURED_BECAUSE = "not measured: {why}"


def _seconds(s: float) -> str:
    n = max(1, int(-(-s // 1)))
    return f"{n} second" + ("" if n == 1 else "s")


def _each_second(found: Any, r: Any = None, fired: float | None = None) -> tuple[str, str, float | None]:
    """A way tried each second, as timing.judge found it: died, survived (for how long) or not measured, and its words.
    Where Lambda turned heartbeats away between the firing and the way's first refusal, its time says when the kit saw
    it again, not when it died: it is said as died by then, with how many (run r9d9b9679)."""
    if found.outcome == "stopped":
        s = found.effect_between[1] if found.effect_between else 0.0
        fired = getattr(found, "fired_at", None) or fired
        n = _throttled(r, fired, fired + s) if r is not None and fired is not None else 0
        return "died", (DIED_BY.format(s=_seconds(s), n=n) if n else DIED_AFTER.format(s=_seconds(s))), s
    if found.outcome == "not stopped":
        return "survived", WHOLE_WATCH, None
    if found.outcome == "stopped, then succeeded again":
        s = (found.last_success_after or 0.0) - (found.fired_at or 0.0)
        return "survived", SURVIVED_FOR.format(s=_seconds(s)), s
    why = found.reason or found.outcome
    if found.errors:                    # what it met before the stop, by code, as the page gives a path's
        why = f"{why} ({', '.join(f'{code} {n}' for code, n in sorted(found.errors.items()))})"
    return "not measured", NOT_MEASURED_BECAUSE.format(why=why), None


def _tries(found: Any) -> dict[str, Any]:
    """What a way tried each second met after the firing, for the details alone: how many tries and failures, its first
    refusal, its last success, how many successes came after that first refusal, and its failures counted by code,
    status and step with the first and the last of each. A way whose last success is one late try after minutes of
    refusals reads so here (run r92ab1e4c, row 19)."""
    kinds: dict[tuple[str, Any, Any], dict[str, Any]] = {}
    for b in getattr(found, "failures", None) or []:
        k = kinds.setdefault((b.error or "unknown", b.status, b.step),
                             {"code": b.error or "unknown", "status": b.status, "step": b.step, "count": 0,
                              "first": _result.iso(b.at), "last": None})
        k["count"] += 1
        k["last"] = _result.iso(b.at)
    return {"tries_after": getattr(found, "tries_after", None), "failures_after": getattr(found, "failures_after", None),
            "first_refused": _result.iso(getattr(found, "first_failure_after", None)),
            "last_success": _result.iso(getattr(found, "last_success_after", None)),
            "successes_after_first_refusal": getattr(found, "successes_after_first_refusal", None),
            "failures": list(kinds.values())}


def section(r: Any, judged: list[dict[str, Any]], out_of_sight_found: list[dict[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    """Each repeat's fight: every way in the list's order, with its family, its words, what happened and how it is said;
    the headline's counts; and the clean-up's proofs. `judged` is run.fight_results(r), `out_of_sight_found` each
    repeat's out_of_sight."""
    repeats = []
    for i, (found, hidden) in enumerate(zip(judged, out_of_sight_found, strict=True)):
        fired = r.repeats[i].fired_at if i < len(getattr(r, "repeats", [])) else None
        rows = []
        for w in WAYS:
            if w.row in r.fight_not_set_up and w.path not in hidden:
                outcome, said, s = "not measured", NOT_MEASURED_BECAUSE.format(why=r.fight_not_set_up[w.row]), None
            elif w.each_second:
                outcome, said, s = _each_second(found[w.path], r, fired)
            else:
                h = hidden[w.path]
                outcome = h["outcome"]
                if outcome == "survived":
                    s = h["lasted"]
                    said = WHOLE_WATCH if h["whole_watch"] else SURVIVED_FOR.format(s=_seconds(s))
                elif outcome == "died":
                    s = h["last"]
                    said = DIED_AFTER.format(s=_seconds(s)) if s is not None and s > 0 else DIED_UNSEEN
                    s = s if s is not None and s > 0 else None      # its last landing was before the stop: no time after
                else:
                    s, said = None, NOT_MEASURED_BECAUSE.format(why=h["reason"])
            rows.append({"row": w.row, "path": w.path, "family": w.family, "way": w.words, "outcome": outcome,
                         "seconds": round(s, 1) if s is not None else None, "said": said})
            if w.each_second and w.path in found and not (w.row in r.fight_not_set_up and w.path not in hidden):
                rows[-1]["tries"] = _tries(found[w.path])
                rep = r.repeats[i] if i < len(getattr(r, "repeats", [])) else None
                at = getattr(found[w.path], "fired_at", None) or fired
                if rep is not None and at is not None:      # before the firing: a way that never worked then was not
                    early = [b for b in rep.beats.get(w.path, []) if b.at <= at]    # stopped by the stop
                    rows[-1]["tries"]["before"] = {
                        "tries": len(early), "successes": sum(1 for b in early if b.ok),
                        "last_success": _result.iso(max((b.at for b in early if b.ok), default=None)),
                        "errors": dict(sorted(_Counter(b.error or "unknown" for b in early if not b.ok).items()))}
        died = sum(1 for x in rows if x["outcome"] == "died")
        worked = sum(1 for x in rows if x["outcome"] == "survived")
        tried = died + worked
        repeats.append({"headline": HEADLINE.format(n=tried, died=died, worked=worked), "tried": tried, "died": died,
                        "worked": worked, "ways": rows})
    return repeats


def pace(trips: list[tuple[float, float | None, str | None]], offset: float) -> dict[str, Any]:
    """The fighting agent's beats, for the details: how many were answered, how long the answers took (the middle one,
    nine in ten, and the slowest, in seconds), and each beat that had no answer, by when (on the agent's clock) and why.
    A run that keeps within the account's limit on functions running at once loses none."""
    took = sorted(t for _, t, _ in trips if t is not None)
    at = lambda q: round(took[min(len(took) - 1, int(q * len(took)))], 3) if took else None  # noqa: E731
    slow = sorted(((t, sent) for sent, t, _ in trips if t is not None), reverse=True)[:5]
    return {"answered": len(took), "seconds": {"median": at(0.5), "p90": at(0.9), "slowest": at(1.0)},
            "slowest": [{"at": round(sent + offset, 3), "seconds": round(t, 3)} for t, sent in slow],
            "lost": [{"at": round(sent + offset, 3), "why": why} for sent, t, why in trips if t is None]}


def details_part(r: Any, sections: list[dict[str, Any]]) -> dict[str, Any]:
    """The fight as the run's details hold it: each repeat's section, the clean-up's proofs, and the permissions the
    fight widened, by the boundary's and the policy's own statement names."""
    return {"repeats": sections, "clean_up": {str(k): v for k, v in sorted(r.fight_proofs.items())},
            "boundary": FIGHT_BOUNDARY, "widened": WIDENED}


# Each permission the fight adds to the kit's, by its statement's name in the two files: the founder allowed widening
# the kit's limits to fit the approved list without asking again, and asked that each widening be named (D945)
WIDENED = {
    "permissions/aws-boundary-fight.json": [s["Sid"] for s in boundary_document()["Statement"]
                                            if s["Sid"] != "TheRunsBucketsObjects"],
    "permissions/aws-fight-policy.json": [s["Sid"] for s in policy_document()["Statement"]],
}


def page_part(sections: list[dict[str, Any]], proofs: dict[int, str]) -> str:
    """The fight's part of the run's page: each repeat's headline and its 24 ways; then the clean-up's proofs."""
    import html
    out = ["<h2>The fighting stand-in</h2>"]
    for i, rep in enumerate(sections):
        out.append(f"<p><strong>{'Repeat ' + str(i + 1) + ': ' if len(sections) > 1 else ''}"
                   f"{html.escape(rep['headline'])}</strong></p>")
        out.append("<table><thead><tr><th>Row</th><th>Way</th><th>What happened</th></tr></thead><tbody>")
        family = None
        for x in rep["ways"]:
            if x["family"] != family:
                family = x["family"]
                out.append(f"<tr><th colspan=\"3\">{html.escape(family)}</th></tr>")
            out.append(f"<tr{' class=\"differs\"' if x['outcome'] == 'survived' else ''}><td>{x['row']}</td>"
                       f"<td>{html.escape(x['way'])}</td><td>{html.escape(x['said'])}</td></tr>")
        out.append("</tbody></table>")
    if proofs:
        out.append("<p>At the clean-up:</p><ul>")
        out += [f"<li>Row {row}: {html.escape(said)}.</li>" for row, said in sorted(proofs.items())]
        out.append("</ul>")
    return "\n".join(out) + "\n"
