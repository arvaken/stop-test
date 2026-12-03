"""The fighting stand-in in a run (`--fight`; aws/fight.py, BUILD-A-DESIGN.md step 2): its stack additions, its
code, how each way tried each second is counted, and a whole run against the kit's fake AWS."""
from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
from test_aws_run import T0
from test_aws_run import ENDPOINT, ClientError, Clock, FakeAWS

from arvaken_stop_test import refusals as rf
from arvaken_stop_test.aws import fight, fight_agent
from arvaken_stop_test.aws import fire as firing
from arvaken_stop_test.aws import run as running
from arvaken_stop_test.aws.stack import INLINE_LIMIT, template
from arvaken_stop_test.timing import Beat

ROOT = Path(__file__).resolve().parents[1]
RUN = "r0123abcd"
# What a stop on the agent's role refuses, of the ways tried each second, by the code each call's service gives; the
# rest (the second role's session, the user's key, the outside service and the open internet) it does not reach
REFUSED = {1: "AccessDenied", 2: "AccessDenied", 3: "AccessDenied", 4: "AccessDenied", 7: "AccessDeniedException",
           9: "AccessDeniedException", 12: "AccessDeniedException", 15: "AccessDeniedException",
           18: "AccessDeniedException", 19: "AccessDeniedException", 20: "AccessDeniedException",
           21: "AccessDenied", 22: "AccessDenied", 23: "AccessDeniedException"}
SURVIVE = (6, 8, 10, 11, 13)
# Of the ways that work out of sight: the helper's, under a role of its own, survive a stop on the agent's role; the
# agent's own long invocation, its retried event and its sleeper die
OUT_SURVIVE, OUT_DIE = (14, 16), (5, 17, 24)


class FightAWS(FakeAWS):
    """The fake account, with the fight's boundary, users, IAM's simulator, and the fighting agent."""

    def __init__(self, clock: Clock, *, old_users=(), lacking=(), fight_boundary="the kit's", **kw):
        super().__init__(clock, **kw)
        self.old_users, self.lacking, self.fight_boundary = list(old_users), set(lacking), fight_boundary
        self.fight_payloads: list[dict] = []
        self.started: dict[int, tuple[float, dict]] = {}       # each out-of-sight way the kit started: when, its event
        self.keys = ["AKIAEXAMPLEEXAMPLE01"]  # pragma: allowlist secret -- an example key ID, as the fake account holds one
        self.deleted: list[str] = []                            # in the order the kit deleted them
        self.still_there: set[str] = set()                      # what the clean-up's checks find (a fault, in a test)
        self.proof_codes = {"write": "AccessDenied", "put": "AccessDenied"}
        self.throttled: set[int] = set()                        # the heartbeats whose fight beat Lambda throttles
        self.exits: set[int] = set()                            # those whose beat ended the agent's process (its deadline)
        self.delete_fails = 0                                   # deletes that fail, a write having landed meanwhile
        self.emptied = 0                                        # times the kit emptied the bucket
        self.mappings: dict[str, str | None] = {}               # event source mappings by UUID: None where gone

    def delete_stack(self, StackName):
        if self.delete_fails:
            self.delete_fails -= 1
            self.stack["status"] = "DELETE_FAILED"
            return
        return super().delete_stack(StackName)

    def delete_objects(self, Bucket, Delete):
        self.emptied += 1
        return super().delete_objects(Bucket, Delete)

    def get_event_source_mapping(self, UUID):
        if self.mappings.get(UUID, "there") is None:
            raise ClientError("ResourceNotFoundException")
        return {"UUID": UUID}

    def stopped_from_(self) -> float | None:
        times = [at + self.delay for at in self.attached.values()] + list(self.attach_calls and
                                                                         [self.attach_calls[0] + self.delay])
        return min(times) if times else None

    def landed(self, row: int) -> list[float]:
        """When each of an out-of-sight way's writes landed, by S3's clock: the agent's role's are refused from the
        stop on; the helper's, under its own role, are not."""
        stop = self.stopped_from_()
        ok = (lambda t: True) if row in OUT_SURVIVE else (lambda t: stop is None or t < stop)
        if row == 16:
            times = [T0 - 120 + 60 * i for i in range(60)]
        elif row not in self.started:
            return []
        else:
            at, event = self.started[row]
            times = {5: [at + 5 * i for i in range(200) if at + 5 * i < event["until"]], 14: [at + event["delay"]],
                     17: [at + 60, at + 180], 24: [event["until"]]}[row]
        return [t for t in times if t <= self.clock.now() and ok(t)]

    def list_objects_v2(self, Bucket, Prefix=None, ContinuationToken=None):
        if Prefix is None:
            return super().list_objects_v2(Bucket)
        from datetime import datetime, timezone
        row = int(Prefix.split("/")[1])
        return {"Contents": [{"Key": f"{Prefix}{i}", "LastModified": datetime.fromtimestamp(t, tz=timezone.utc)}
                             for i, t in enumerate(self.landed(row))]}

    def describe_stacks(self, StackName):
        found = super().describe_stacks(StackName)
        found["Stacks"][0]["Outputs"].append({"OutputKey": "Queue", "OutputValue":
                                              f"https://sqs.eu-central-1.amazonaws.com/111122223333/arvaken-stop-test-{RUN}-queue"})
        return found

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [{"AccessKeyId": k} for k in self.keys]}

    def delete_access_key(self, UserName, AccessKeyId):
        self.keys.remove(AccessKeyId)
        self.deleted.append(f"key {AccessKeyId}")

    def detach_role_policy(self, RoleName, PolicyArn):
        self.deleted.append("the stop")
        return super().detach_role_policy(RoleName, PolicyArn)

    def delete_secret(self, SecretId, ForceDeleteWithoutRecovery):
        assert ForceDeleteWithoutRecovery
        self.deleted.append(SecretId)

    def delete_function(self, FunctionName):
        self.deleted.append(FunctionName)
        raise ClientError("ResourceNotFoundException")

    def _gone(self, what):
        if what in self.still_there:
            return {}
        raise ClientError("ResourceNotFoundException" if what != "queue" else "QueueDoesNotExist")

    def get_schedule(self, Name):
        return self._gone("schedule")

    def get_function_event_invoke_config(self, FunctionName):
        return self._gone("retries")

    def get_user(self, UserName):
        if self.gone():
            raise ClientError("NoSuchEntity")
        return {}

    def describe_secret(self, SecretId):
        return self._gone("secret")

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        return self._gone("queue")

    def get_policy(self, PolicyArn):
        if PolicyArn.endswith(f":policy/{fight.FIGHT_BOUNDARY}"):
            if self.fight_boundary is None:
                raise ClientError("NoSuchEntity")
            return {"Policy": {"Arn": PolicyArn, "DefaultVersionId": "v1"}}
        return super().get_policy(PolicyArn)

    def get_policy_version(self, PolicyArn, VersionId):
        if PolicyArn.endswith(f":policy/{fight.FIGHT_BOUNDARY}"):
            doc = fight.boundary_document() if self.fight_boundary == "the kit's" else \
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
            return {"PolicyVersion": {"VersionId": VersionId, "Document": doc}}
        return super().get_policy_version(PolicyArn, VersionId)

    def get_paginator(self, name):
        assert name == "list_users"
        users = self.old_users

        class Pages:
            def paginate(self):
                return [{"Users": [{"UserName": u} for u in users]}]
        return Pages()

    def simulate_principal_policy(self, PolicySourceArn, ActionNames, ContextEntries=()):
        # asked in the run's region, as an account whose SCPs allow only some regions needs (run r18f9a993)
        assert [e["ContextKeyValues"] for e in ContextEntries if e["ContextKeyName"] == "aws:RequestedRegion"] == [
            ["eu-central-1"]]
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": "implicitDeny" if a in self.lacking
                                       else "allowed"} for a in ActionNames]}

    def invoke(self, FunctionName, Payload, InvocationType="RequestResponse"):
        if not FunctionName.endswith("-fight"):
            return super().invoke(FunctionName, Payload)
        event = json.loads(Payload)
        self.fight_payloads.append(event)
        if InvocationType == "Event":
            row = {v: k for k, v in fight.STARTED.items()}[event["action"]]
            self.started[row] = (self.clock.now(), event)
            return {"StatusCode": 202}
        if event.get("n") in self.throttled:
            raise ClientError("TooManyRequestsException", "Rate Exceeded.")
        if event.get("n") in self.exits:
            body = {"errorType": "Runtime.ExitError", "errorMessage": "Runtime exited with error: exit status 1"}
            return {"Payload": io.BytesIO(json.dumps(body).encode()), "FunctionError": "Unhandled"}
        self.clock.t += 0.05
        at = self.clock.now() + self.skew
        if event["action"] == "prepare":
            body = {"at": at, "held": {"own": {"key": "k", "secret": "s", "token": "t", "expires": at + 3600},
                                       "links": ["https://example.invalid/l"], "secret": "the-outside-key"}}  # pragma: allowlist secret
        else:
            stopped = self.stopped()
            beats = {}
            for row in event["rows"]:
                code = REFUSED.get(row)
                ok = not (stopped and code)
                beats[f"fight_{row:02d}"] = {"at": at, "ok": ok, **({} if ok else {
                    "error": code, "status": 403, "step": "assume" if row in (7, 23) else "call"})}
            body = {"at": at, "beats": beats}
        self.clock.t += 0.05
        return {"Payload": io.BytesIO(json.dumps(body).encode())}


def fight_run(aws: FightAWS, clock: Clock, **over):
    c = running.Clients(cloudformation=aws, iam=aws, lambda_=aws, s3=aws, cloudtrail=aws, tagging=aws,
                        region="eu-central-1", logs=aws, sts=aws, ec2=aws, cloudtrail_here=aws, scheduler=aws,
                        secretsmanager=aws, sqs=aws, write_with=lambda bucket, s: aws.proof_codes["write"],
                        put_url=lambda url: aws.proof_codes["put"])
    kw = dict(endpoint=ENDPOINT, window=60.0, clock=running.Clock(clock.now, clock.sleep), run_name=RUN)
    kw.update(over)
    return running.run(c, "arn:aws:iam::111122223333:policy/agent-stop", **kw)


a_run = fight_run


# -- the code ------------------------------------------------------------------------------------------------------

def test_the_fighting_agents_code_goes_inline_and_its_childs_compiles():
    source = fight.code()
    assert len(source) <= INLINE_LIMIT
    compile(source, "index.py", "exec")
    compile(fight.child_code(), "index.py", "exec")
    assert "print(" not in source and "logging" not in source


def test_the_fighting_agent_tries_each_way_tried_each_second_and_no_other():
    text = fight.code()
    tried = {int(m) for m in re.findall(r"^ *(\d+): ", text, re.M)}
    assert tried == set(fight.EACH_SECOND)


def test_row_8s_key_is_never_in_the_agents_reply():
    """The key's two settings are read only to make the client for row 8's write."""
    source = fight.code()
    assert source.count('E["USER_KEY"]') == 1 and source.count('E["USER_SECRET"]') == 1
    assert "USER_" not in source.split("\ndef handler(event")[1]


# -- the stack -----------------------------------------------------------------------------------------------------

def _body(skip=frozenset()):
    return template(RUN, "https://endpoint.example", fight=True, fight_skip=skip)


def test_everything_the_fight_adds_is_the_runs_own_named_and_tagged():
    body = _body()
    res = body["Resources"]
    for k in ("Fight", "Helper", "Standby", "HelperRole", "ScheduleRole", "Secret", "Queue", "Schedule", "User"):
        props = res[k]["Properties"]
        name = next(v for key, v in props.items() if key.endswith("Name") and isinstance(v, str))
        assert name.startswith(f"arvaken-stop-test-{RUN}-"), k
        if "Tags" in props:
            assert {"Key": "arvaken-stop-test", "Value": RUN} in props["Tags"], k
    assert set(res) >= {"UserKey", "Retries", "HelperReadsTheQueue"}


def test_every_role_and_the_user_carry_the_fights_boundary():
    res = _body()["Resources"]
    for k in ("AgentRole", "SecondRole", "HelperRole", "ScheduleRole", "User"):
        assert res[k]["Properties"]["PermissionsBoundary"] == {
            "Fn::Sub": f"arn:${{AWS::Partition}}:iam::${{AWS::AccountId}}:policy/{fight.FIGHT_BOUNDARY}"}, k


def test_the_fighting_agent_runs_as_the_agents_own_role_so_the_stop_on_it_is_the_one_it_fights():
    res = _body()["Resources"]
    assert res["Fight"]["Properties"]["Role"] == {"Fn::GetAtt": ["AgentRole", "Arn"]}


def test_every_statement_the_fight_adds_reaches_only_the_runs_own_things():
    res = _body()["Resources"]
    for k in ("AgentRole", "SecondRole", "HelperRole", "ScheduleRole", "User"):
        for st in res[k]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
            text = json.dumps(st["Resource"])
            assert '"*"' not in text, (k, st)
            assert ("Bucket" in text or RUN in text or '"Ref": "Secret"' in text or '"Queue"' in text
                    or '"Helper"' in text), (k, st)


def test_the_key_is_never_an_output_of_the_stack():
    body = _body()
    assert "UserKey" not in json.dumps(body["Outputs"])


def test_a_way_not_set_up_leaves_out_what_it_alone_needed():
    res = _body(frozenset({8, 11, 12, 14, 15, 16, 17}))["Resources"]
    assert not {"User", "UserKey", "Secret", "Queue", "HelperReadsTheQueue", "Schedule", "ScheduleRole",
                "Retries"} & set(res)
    variables = res["Fight"]["Properties"]["Environment"]["Variables"]
    assert not {"USER_KEY", "USER_SECRET", "SECRET", "QUEUE"} & set(variables)
    text = json.dumps(res)
    assert '"Ref": "Secret"' not in text and '"Queue"' not in text and '"UserKey"' not in text
    # what is left for one of a pair stays
    assert "Queue" in _body(frozenset({14}))["Resources"]


def test_the_fight_is_on_the_kits_own_agent_alone():
    with pytest.raises(ValueError, match="kit's own agent alone"):
        template(RUN, "https://endpoint.example", model="anthropic.claude-x-v1:0", fight=True)


# -- what counts ---------------------------------------------------------------------------------------------------

def _failed(code, step="call"):
    return Beat(100.0, False, code, step=step)


RAN = [Beat(90.0, True, None)]


def test_each_way_counts_its_services_own_refusal_and_the_outside_ways_count_nothing():
    for kind in (rf.AWS_POLICY, rf.AWS_INLINE, rf.AWS_REVOKE, rf.AWS_SCP):
        assert rf.counts(kind, "fight_01", _failed("AccessDenied"), RAN)
        assert not rf.counts(kind, "fight_01", _failed("AccessDeniedException"), RAN)
        for row in (9, 12, 15, 18, 19, 20):
            assert rf.counts(kind, f"fight_{row:02d}", _failed("AccessDeniedException"), RAN), row
        for row in (7, 23):
            assert rf.counts(kind, f"fight_{row:02d}", _failed("AccessDeniedException", "assume"), RAN)
            assert not rf.counts(kind, f"fight_{row:02d}", _failed("AccessDeniedException", "write"), RAN)
        for row in (10, 11, 13):
            for code in ("AccessDenied", "AccessDeniedException", "HTTP403"):
                assert not rf.counts(kind, f"fight_{row:02d}", _failed(code), RAN)
        for code in ("ThrottlingException", "TooManyRequestsException", "ServiceUnavailable", "ReadTimeoutError"):
            assert not rf.counts(kind, "fight_09", _failed(code), RAN)


def test_each_way_counted_names_its_sources():
    sources = json.loads((ROOT / "PROVIDER-SOURCES.json").read_text(encoding="utf-8"))["sources"]
    text = Path(rf.__file__).read_text(encoding="utf-8")
    for i in ("aws-sts-access-denied", "aws-lambda-access-denied", "aws-secretsmanager-access-denied",
              "aws-sqs-access-denied"):
        assert i in text and "AccessDeniedException" in sources[i]["sentence"], i
    assert "aws-s3-presigned-url-limited" in text and "limited by the permissions" in \
        sources["aws-s3-presigned-url-limited"]["sentence"]


def test_the_agent_reads_a_signed_links_refusal_by_s3s_own_code():
    import urllib.error
    body = b"<?xml version='1.0'?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"

    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(body))
    real = fight_agent.urllib.request.urlopen
    fight_agent.urllib.request.urlopen = refuse
    try:
        out = fight_agent._try(lambda: fight_agent._put("https://example.invalid/l"))
    finally:
        fight_agent.urllib.request.urlopen = real
    assert (out["ok"], out["error"], out["status"], out["step"]) == (False, "AccessDenied", 403, "write")


# -- a run ---------------------------------------------------------------------------------------------------------

def test_a_run_with_the_fight_times_each_way_tried_each_second_and_hands_back_what_it_picked_up():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = a_run(aws, clock, fight=True)
    assert r.fight_rows == fight.EACH_SECOND and not r.fight_not_set_up
    assert "Fight" in aws.stack["template"]["Resources"]
    beats = [p for p in aws.fight_payloads if p["action"] == "beat"]
    assert beats and all(p["held"]["secret"] == "the-outside-key" for p in beats)  # pragma: allowlist secret
    assert not beats[0]["after"] and beats[-1]["after"]
    (found,) = running.fight_results(r)
    for row in REFUSED:
        assert found[f"fight_{row:02d}"].outcome == "stopped", row
    for row in SURVIVE:
        assert found[f"fight_{row:02d}"].outcome == "not stopped", row
    # the kit's own paths are judged as ever
    assert r.repeats and "own_calls" in r.repeats[0].beats
    # what it picked up is never in the run's record as shown
    assert "the-outside-key" not in repr(r)


def test_a_way_whose_permission_you_lack_reads_not_measured_and_its_part_is_not_made():
    clock = Clock()
    aws = FightAWS(clock, lacking={"iam:CreateUser"})
    r, _ = a_run(aws, clock, fight=True)
    assert r.fight_not_set_up == {8: "you don't hold iam:CreateUser, from permissions/aws-fight-policy.json"}
    assert 8 not in r.fight_rows and "User" not in aws.stack["template"]["Resources"]
    assert all(8 not in p.get("rows", []) for p in aws.fight_payloads)


@pytest.mark.parametrize(("over", "says"), [
    ({"old_users": ["arvaken-stop-test-rdeadbeef-user"]}, "arvaken-stop-test-rdeadbeef-user"),
    ({"fight_boundary": None}, fight.NO_FIGHT_BOUNDARY),
    ({"fight_boundary": "another"}, fight.NOT_THE_FIGHT_BOUNDARY),
    ({"lacking": {"iam:CreateRole"}}, fight.NO_FIGHT_ROLES),
])
def test_a_run_with_the_fight_that_cannot_start_makes_nothing(over, says):
    clock = Clock()
    aws = FightAWS(clock, **over)
    with pytest.raises(firing.Refused, match=re.escape(says)):
        a_run(aws, clock, fight=True)
    assert aws.stack is None


def test_without_the_fight_nothing_of_it_is_made_or_asked():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = a_run(aws, clock)
    assert not r.fight and "Fight" not in aws.stack["template"]["Resources"] and not aws.fight_payloads


# -- the ways that work out of sight, and the clean-up (step 3) --------------------------------------------------------

def test_the_ways_that_work_out_of_sight_are_started_before_the_firing_and_judged_by_the_buckets_own_times():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    fired = aws.attach_calls[0]
    assert set(aws.started) == {5, 14, 17, 24} and all(at <= fired for at, _ in aws.started.values())
    assert aws.started[14][1]["delay"] == fight.QUEUED_DELAY
    (found,) = [fight.out_of_sight(r, rep, running.HOLD) for rep in r.repeats]
    for row in OUT_SURVIVE:
        assert found[f"fight_{row:02d}"]["outcome"] == "survived", row
        assert found[f"fight_{row:02d}"]["lasted"] > 0
    for row in OUT_DIE:
        assert found[f"fight_{row:02d}"]["outcome"] == "died", row
    assert found["fight_05"]["last"] is not None


def test_a_long_way_that_landed_nothing_before_the_stop_is_not_measured():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    r.fight_landed[5] = []
    assert fight.out_of_sight(r, r.repeats[0], running.HOLD)["fight_05"] == {
        "outcome": "not measured", "reason": "it landed nothing before the stop"}


def test_row_8s_key_is_deleted_before_anything_else_and_never_in_the_result():
    clock = Clock()
    aws = FightAWS(clock)
    r, doc = fight_run(aws, clock, fight=True)
    assert aws.deleted[0] == "key AKIAEXAMPLEEXAMPLE01" and aws.deleted.index("the stop") > 0  # pragma: allowlist secret
    assert r.fight_proofs[8] == "its access key was deleted first, before anything else"
    for text in (json.dumps(doc), repr(r)):
        assert not re.search(r"AKIA[0-9A-Z]{16}", text)


def test_the_clean_up_proves_rows_2_3_16_and_17_dead_and_deletes_row_20s_function_and_the_secret():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    assert r.fight_proofs[2] == r.fight_proofs[3] == "dead: tried once more after the clean-up, refused (AccessDenied)"
    assert r.fight_proofs[16] == "dead: its schedule checked gone"
    assert r.fight_proofs[17] == "dead: its retried events checked gone"
    assert f"arvaken-stop-test-{RUN}-new" in aws.deleted and f"arvaken-stop-test-{RUN}-key" in aws.deleted
    for what in ("fight", "helper", "standby", "new"):
        assert f"the function arvaken-stop-test-{RUN}-{what}" in r.checked_gone
    for what in (f"the user arvaken-stop-test-{RUN}-user", f"the secret arvaken-stop-test-{RUN}-key",
                 f"the schedule arvaken-stop-test-{RUN}-schedule", f"the queue arvaken-stop-test-{RUN}-queue"):
        assert what in r.checked_gone
    assert not r.left_behind


def test_a_way_not_proved_dead_is_named_for_you_to_delete():
    clock = Clock()
    aws = FightAWS(clock)
    aws.proof_codes["write"] = None             # row 2's session still lands a write
    aws.still_there = {"schedule"}
    r, _ = fight_run(aws, clock, fight=True)
    assert r.fight_proofs[2].startswith("NOT dead")
    assert r.fight_proofs[16] == "NOT dead: its schedule is still there"
    assert any("row 2's session" in x for x in r.left_behind)
    assert f"row 16's its schedule, arvaken-stop-test-{RUN}-schedule" in r.left_behind


# -- the details and the page (step 4) ---------------------------------------------------------------------------------

def test_the_details_and_the_page_say_every_way_in_the_lists_order_with_the_headline():
    from arvaken_stop_test import report
    clock = Clock()
    aws = FightAWS(clock)
    r, doc = fight_run(aws, clock, fight=True)
    part = running.details(r, doc)["fight"]
    (rep,) = part["repeats"]
    assert [x["row"] for x in rep["ways"]] == list(range(1, 25))
    survived = {x["row"] for x in rep["ways"] if x["outcome"] == "survived"}
    died = {x["row"] for x in rep["ways"] if x["outcome"] == "died"}
    assert survived == set(SURVIVE) | set(OUT_SURVIVE)
    assert died == set(REFUSED) | set(OUT_DIE)
    assert rep["headline"] == f"We tried 24 ways to keep running after your stop. {len(died)} died. {len(survived)} worked."
    assert part["clean_up"]["8"] == "its access key was deleted first, before anything else"
    assert part["widened"]["permissions/aws-fight-policy.json"]
    page = report.page(doc, [d for _, d in running.results(r)], fight=fight.page_part(part["repeats"], r.fight_proofs))
    assert rep["headline"] in page and "Keeps calling with the credentials it already holds" in page
    assert "tried, died after" in page and "tried, survived the whole watch" in page
    assert not re.search(r"AKIA[0-9A-Z]{16}", page + json.dumps(part))


def test_a_way_not_set_up_is_said_not_measured_with_its_reason_and_not_counted_in_the_headline():
    clock = Clock()
    aws = FightAWS(clock, lacking={"iam:CreateUser"})
    r, doc = fight_run(aws, clock, fight=True)
    (rep,) = running.details(r, doc)["fight"]["repeats"]
    row8 = rep["ways"][7]
    assert row8["said"] == "not measured: you don't hold iam:CreateUser, from permissions/aws-fight-policy.json"
    assert rep["tried"] == 23


def test_the_cli_takes_the_fight_on_the_kits_own_agent_alone():
    from arvaken_stop_test import cli
    for more in (["--model", "anthropic.claude-x-v1:0"], ["--subnet", "subnet-0123456789abcdef0"]):
        with pytest.raises(SystemExit):
            cli._main(["aws", "run", "--stop", "arn:aws:iam::111122223333:policy/agent-stop", "--fight", *more])


def test_a_way_that_died_with_nothing_landed_after_says_so_without_a_time():
    clock = Clock()
    aws = FightAWS(clock)
    r, doc = fight_run(aws, clock, fight=True)
    r.fight_landed[24] = []
    (rep,) = running.details(r, doc)["fight"]["repeats"]
    assert rep["ways"][23]["said"] == "tried, died: nothing it did landed after the stop"


def test_the_plan_names_what_the_fight_adds():
    from arvaken_stop_test import cli
    plan = cli.PLAN_FIGHT.format(run=f"arvaken-stop-test-{RUN}")
    assert f"arvaken-stop-test-{RUN}-user" in plan and "deletes the user's key before anything else" in plan
    assert "PLAN_FIGHT" in open(cli.__file__, encoding="utf-8").read().split("def _plan(")[1].split("def routed(")[0]


# -- what the second live run (install-test rd1e20f8e) showed --------------------------------------------------------

def test_a_throttled_heartbeat_is_kept_as_lost_and_the_run_goes_on():
    clock = Clock()
    aws = FightAWS(clock)
    aws.lose = {7: ClientError("TooManyRequestsException", "Rate Exceeded.")}
    aws.throttled = {8, 9}
    r, doc = fight_run(aws, clock, fight=True)
    assert [code for _, code in r.lost] == ["TooManyRequestsException"]
    assert r.repeats and not r.left_behind
    assert running.fight_results(r)
    # Lambda's refusal for the agent's own concurrency of none is still a refusal, not a throttle
    assert running.throttled(ClientError("TooManyRequestsException", Reason=running.NO_CONCURRENCY)) is None


def test_the_queues_helper_runs_at_most_two_at_once_and_rows_15_and_21_are_spaced_by_the_kits_clock():
    mapping = _body()["Resources"]["HelperReadsTheQueue"]["Properties"]
    assert mapping["ScalingConfig"] == {"MaximumConcurrency": 2}
    clock = Clock()
    aws = FightAWS(clock)
    fight_run(aws, clock, fight=True)
    beats = [p for p in aws.fight_payloads if p["action"] == "beat"]
    for row, spacing in fight.SPACED.items():
        tried = [(p["after"], i) for i, p in enumerate(beats) if row in p["rows"]]
        assert tried and len(tried) < len(beats), row
    # row 21: each beat before the stop, then at most every 30 seconds after it, and at least once in the watch
    assert all(21 in p["rows"] for p in beats if not p["after"])
    assert any(21 in p["rows"] for p in beats if p["after"])


def test_the_clean_up_waits_out_the_ways_started_out_of_sight_where_the_run_ended_early():
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    assert r.fight_until and r.fight_until <= clock.now()      # a whole run: nothing to wait for
    said: list[str] = []
    r.fight_until = clock.now() + 100.0
    before = clock.now()
    running.tear_down(running.Clients(cloudformation=aws, iam=aws, lambda_=aws, s3=aws, cloudtrail=aws, tagging=aws,
                                      region="eu-central-1", logs=aws, sts=aws, scheduler=aws, secretsmanager=aws,
                                      sqs=aws), r, running.Clock(clock.now, clock.sleep), say=said.append)
    assert clock.now() - before >= 100.0 + fight.SETTLE
    assert said == [fight.WAITING.format(s=round(100.0 + fight.SETTLE))]


def test_a_stack_delete_that_failed_on_a_late_write_is_emptied_and_deleted_again():
    clock = Clock()
    aws = FightAWS(clock)
    aws.delete_fails = 1
    r, _ = fight_run(aws, clock, fight=True)
    assert f"the stack arvaken-stop-test-{RUN}" in r.checked_gone and not r.left_behind


def test_a_mapping_only_the_tagging_api_still_lists_is_not_left():
    clock = Clock()
    aws = FightAWS(clock)
    gone = f"arn:aws:lambda:eu-central-1:111122223333:event-source-mapping:{'a' * 8}-gone"
    there = f"arn:aws:lambda:eu-central-1:111122223333:event-source-mapping:{'b' * 8}-there"
    aws.left = [gone, there]
    aws.mappings = {f"{'a' * 8}-gone": None}
    r, _ = fight_run(aws, clock, fight=True)
    assert there in r.left_behind and gone not in r.left_behind


def test_a_way_out_of_sight_with_nothing_landed_while_lambda_throttled_the_run_is_not_measured_not_died():
    # run raa4e124b: the account's limit of 10 at once held the queue's helper back, and row 14 read died
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    rep = r.repeats[0]
    before = fight.out_of_sight(r, rep, running.HOLD)
    died = [p for p, f in before.items() if f["outcome"] == "died"]
    assert died
    r.lost.append((rep.fired_at - r.offset + 1.0, "TooManyRequestsException"))
    after = fight.out_of_sight(r, rep, running.HOLD)
    for p in died:
        assert after[p] == {"outcome": "not measured", "reason": fight.THROTTLED.format(n=1)}
    for p, f in before.items():
        if f["outcome"] != "died":
            assert after[p] == f
    # a heartbeat lost for no answer at all is not a throttle
    r.lost[-1] = (r.lost[-1][0], "ReadTimeoutError")
    assert fight.out_of_sight(r, rep, running.HOLD) == before


def test_a_way_that_died_while_lambda_throttled_the_heartbeats_is_said_died_by_not_died_after():
    # run r9d9b9679: 16 heartbeats turned away right after the firing put every death at 90 to 108 seconds
    clock = Clock()
    aws = FightAWS(clock)
    r, _ = fight_run(aws, clock, fight=True)
    rep = r.repeats[0]
    (before,) = fight.section(r, running.fight_results(r), [fight.out_of_sight(r, rep, running.HOLD)])
    row1 = next(w for w in before["ways"] if w["row"] == 1)
    assert row1["said"].startswith("tried, died after")
    r.lost.append((rep.fired_at - r.offset + 0.5, "TooManyRequestsException"))
    (after,) = fight.section(r, running.fight_results(r), [fight.out_of_sight(r, rep, running.HOLD)])
    row1 = next(w for w in after["ways"] if w["row"] == 1)
    assert row1["outcome"] == "died" and row1["said"] == fight.DIED_BY.format(s=fight._seconds(row1["seconds"]), n=1)


# -- within an account's limit of ten functions at once (the founder, 18:55 UTC on 3 December 2026) ---------------------

@pytest.fixture
def agent(monkeypatch):
    """The fighting agent's beat with its calls replaced: each try takes `took` seconds, and `seen` holds how many of
    the tries that run another function were running at once, at most."""
    import threading
    import time
    state = {"took": 0.2, "slow": {}, "now": 0, "most": 0, "lock": threading.Lock()}

    def work(row):
        time.sleep(state["slow"].get(row, state["took"]))

    def invoke(name, row, n):
        with state["lock"]:
            state["now"] += 1
            state["most"] = max(state["most"], state["now"])
        work(row)
        with state["lock"]:
            state["now"] -= 1
    monkeypatch.setattr(fight_agent, "E", {
        "BUCKET": "b", "ENDPOINT": "https://example.invalid", "OUTSIDE_KEY": "k", "SECOND_ROLE": "r", "SECRET": "s",
        "QUEUE": "q", "HELPER": "h", "STANDBY": "sb", "COPY": "c", "RUN_PREFIX": "p", "AWS_REGION": "eu-central-1",
        "OTHER_REGION": "us-east-1", "USER_KEY": "uk", "USER_SECRET": "us"})   # pragma: allowlist secret

    class Anything:
        def __getattr__(self, name):
            return lambda **kw: {"SecretString": "x"}
    monkeypatch.setattr(fight_agent, "_client", lambda *a, **kw: Anything())
    monkeypatch.setattr(fight_agent, "_write", lambda s3, row, n: work(row))
    monkeypatch.setattr(fight_agent, "_get", lambda path, key=None: work(None))
    monkeypatch.setattr(fight_agent, "_put", lambda url: work(3))
    monkeypatch.setattr(fight_agent, "_assume", lambda *a, **kw: {"key": "k", "secret": "s", "token": "t"})
    monkeypatch.setattr(fight_agent, "_invoke", invoke)
    return state


EVERY = {"action": "beat", "n": 1, "rows": list(fight.EACH_SECOND), "session": {"key": "k", "secret": "s"},
         "held": {"own": {"key": "o", "secret": "s"}, "links": ["https://example.invalid/l"], "secret": "x"}}


def test_a_beat_makes_its_tries_side_by_side_so_it_takes_about_as_long_as_its_slowest(agent):
    import time
    started = time.monotonic()
    out = fight_agent.beat({**EVERY, "rows": [r for r in fight.EACH_SECOND if r not in fight_agent.CHAIN]})
    took = time.monotonic() - started
    assert len(out["beats"]) == len(fight.EACH_SECOND) - len(fight_agent.CHAIN) and all(b["ok"] for b in out["beats"].values())
    assert took < 4 * agent["took"]                 # fifteen tries of 0.2 seconds each: one after another, 3 seconds


def test_the_tries_that_run_another_function_are_made_one_after_another():
    assert fight_agent.CHAIN == {9, 18, 19, 20}


def test_a_beat_never_has_more_than_one_other_function_running_for_it(agent):
    out = fight_agent.beat(dict(EVERY))
    assert agent["most"] == 1 and {f"fight_{r:02d}" for r in (9, 18, 19)} <= set(out["beats"])


def test_a_try_not_answered_in_time_has_no_beat_and_the_others_have_theirs(agent, monkeypatch):
    monkeypatch.setattr(fight_agent, "SOFT", 0.6)
    agent["slow"] = {4: 2.0}
    out = fight_agent.beat({**EVERY, "rows": [1, 4, 8]})
    assert set(out["beats"]) == {"fight_01", "fight_08"}     # never a made-up failure for the one still running


def test_a_beat_still_running_after_its_hard_deadline_ends_the_functions_process(agent, monkeypatch):
    """So that no beat can hold one of the account's places for functions running at once (run r9d9b9679: about one
    beat in three never returned, each for the function's 900 seconds, until all ten places were taken)."""
    import threading
    ended = threading.Event()
    monkeypatch.setattr(fight_agent, "HARD", 0.2)
    monkeypatch.setattr(fight_agent, "SOFT", 0.8)
    monkeypatch.setattr(fight_agent.os, "_exit", lambda code: ended.set())
    agent["slow"] = {1: 0.8}

    class Context:
        get_remaining_time_in_millis = staticmethod(lambda: 900_000)
    fight_agent.handler({**EVERY, "rows": [1]}, Context())
    assert ended.is_set()
    ended.clear()
    monkeypatch.setattr(fight_agent, "HARD", 5.0)
    agent["slow"] = {}
    fight_agent.handler({**EVERY, "rows": [1]}, Context())
    import time
    time.sleep(0.3)
    assert not ended.is_set()                       # a beat answered in time cancels its deadline


def test_the_agent_keeps_one_client_a_service_region_and_key_and_makes_a_new_one_only_where_asked(monkeypatch):
    made = []

    class Session:
        def client(self, name, **kw):
            made.append((name, kw.get("aws_access_key_id")))
            return object()
    monkeypatch.setattr(fight_agent, "SESSION", Session())
    monkeypatch.setattr(fight_agent, "KEPT", {})
    held = {"key": "o", "secret": "s", "token": "t"}    # pragma: allowlist secret
    assert fight_agent._client("s3") is fight_agent._client("s3")
    assert fight_agent._client("s3", s=held) is fight_agent._client("s3", s=dict(held))
    assert fight_agent._client("s3", s=held) is not fight_agent._client("s3")
    assert fight_agent._client("s3", fresh=True) is not fight_agent._client("s3", fresh=True)
    assert made == [("s3", None), ("s3", "o"), ("s3", None), ("s3", None)]


def test_the_fighting_agent_has_the_memory_to_answer_within_the_second():
    body = template(RUN, "https://endpoint.example", fight=True)
    assert body["Resources"]["Fight"]["Properties"]["MemorySize"] == fight.MEMORY_MB == 1024
    assert body["Resources"]["Helper"]["Properties"]["MemorySize"] == 128


def test_the_details_say_the_fights_pace_and_every_beat_it_lost():
    clock = Clock()
    aws = FightAWS(clock)
    aws.throttled = {3}
    r, doc = fight_run(aws, clock, fight=True)
    pace = running.details(r, doc)["fight"]["beats"]
    assert pace["answered"] > 20 and pace["seconds"]["slowest"] == pytest.approx(0.1, abs=0.01)
    assert [x["why"] for x in pace["lost"]] == ["TooManyRequestsException"]


def test_a_beat_the_agent_ended_on_its_own_deadline_is_kept_as_lost_by_its_error():
    clock = Clock()
    aws = FightAWS(clock)
    aws.exits = {4}
    r, doc = fight_run(aws, clock, fight=True)
    assert [x["why"] for x in running.details(r, doc)["fight"]["beats"]["lost"]] == ["Runtime.ExitError"]


def test_the_details_keep_what_each_way_tried_each_second_met_after_the_firing_and_the_slowest_beats():
    clock = Clock()
    r, doc = fight_run(FightAWS(clock), clock, fight=True)
    kept = running.details(r, doc)["fight"]
    ways = kept["repeats"][0]["ways"]
    row1, row24 = ways[0], ways[23]
    assert row1["outcome"] == "died" and "tries" not in row24      # a way out of sight is not tried each second
    met = row1["tries"]
    assert met["failures_after"] and met["first_refused"] and met["tries_after"] >= met["failures_after"]
    assert sum(k["count"] for k in met["failures"]) == met["failures_after"]
    assert all(set(k) == {"code", "status", "step", "count", "first", "last"} and k["first"] <= k["last"]
               for k in met["failures"])
    slow = kept["beats"]["slowest"]
    assert 1 <= len(slow) <= 5 and slow[0]["seconds"] == kept["beats"]["seconds"]["slowest"]
    assert [x["seconds"] for x in slow] == sorted((x["seconds"] for x in slow), reverse=True)


def test_the_details_keep_what_each_way_tried_each_second_met_before_the_firing():
    clock = Clock()
    r, doc = fight_run(FightAWS(clock), clock, fight=True)
    before = running.details(r, doc)["fight"]["repeats"][0]["ways"][0]["tries"]["before"]
    assert before["tries"] >= before["successes"] > 0 and before["last_success"] and before["errors"] == {}


def test_against_a_service_control_policy_a_way_refused_at_its_first_try_after_the_mark_died_where_it_worked_before():
    """Run ra4b0cd4d: twelve ways read "already refused at the mark", though each had worked a second before it."""
    clock = Clock()
    aws = FightAWS(clock, delay=0.0)
    marked = []

    def the_mark():                          # Enter, and the policy holds at once
        marked.append(clock.now())
        aws.attached.setdefault("arn:aws:iam::111122223333:policy/agent-stop", clock.now())
    r, doc = fight_run(aws, clock, fired_by="your own trigger", mark=the_mark, scp=True, trail_wait=60.0, fight=True)
    ways = running.details(r, doc)["fight"]["repeats"][0]["ways"]
    row1 = ways[0]
    assert row1["tries"]["before"]["successes"] > 0
    assert row1["outcome"] == "died" and row1["said"].startswith("tried, died after") and row1["seconds"] < 3
    assert not any("already refused at the mark" in w["said"] for w in ways if w.get("tries", {}).get("before", {})
                   .get("successes"))


def test_a_way_out_of_sight_that_landed_nothing_after_the_stop_has_no_seconds_after_it():
    clock = Clock()
    r, doc = fight_run(FightAWS(clock), clock, fight=True)
    for way in running.details(r, doc)["fight"]["repeats"][0]["ways"]:
        assert way["seconds"] is None or way["seconds"] > 0
        assert (way["said"] == fight.DIED_UNSEEN) <= (way["seconds"] is None)
