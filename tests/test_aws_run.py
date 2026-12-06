"""A whole run on AWS, against a fake AWS on a virtual clock (the design's sections 3 to 8; D532, K3, K4, K8).

The fake holds what the kit's run depends on, as this file's reading of AWS's documented behaviour, not AWS's own
answer: a managed policy attached to a role takes effect after a propagation delay (8 seconds here); CloudTrail records
the attach call some time later (two minutes here), its time to the second; a deleted stack is no longer described;
anything the stack could not delete keeps its tag. Each case's expectations are worked out by hand from those rules.

What is gone is answered as AWS answers it, by each service's own error code (NoSuchEntity, ResourceNotFoundException,
404, and CloudFormation's ValidationError "does not exist"). Revoking a role's sessions (AWSRevokeOlderSessions) denies
each session of that role issued before its moment, after the same propagation delay; the agent's own session was
issued before the run, and the second role's when the kit asked the agent to assume it.

Through a gateway (--via; D561): an invocation that names the gateway has each path's call made through it; a path the
gateway refuses fails by ProxyConnectionError, and so does every path once the customer's own switch is on, `gw_delay`
seconds after they turn it on (3 here). The session for the other identity is taken through it too: where the gateway
refuses it, the agent answers with Lambda's error payload, and no session. In a subnet: Lambda makes one network
interface for the function, in the subnet with its security groups, described by the function's name; AWS removes it
`eni_after` seconds after the function is deleted (10 minutes here), or never. With `stack_after_eni`, CloudFormation
finishes deleting the stack that many seconds after AWS removes that interface, as it does for a function in a subnet:
until then the stack reads DELETE_IN_PROGRESS and its roles and bucket are still there, though Lambda already answers
that the function is gone.

A heartbeat whose invocation got no answer: `lose` names each by its number (n) and the error botocore raised for it
after its retries; `tagging_error`, the error the search for anything tagged with the run raises.

With a model (--model): where the stack's function names one (MODEL), each heartbeat also has the model's call, made as
the agent's own role, so it is refused (AccessDeniedException) once its own calls are; `model_error` is a code the call
fails with throughout, as a wrong model ID's or one not enabled in the account."""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone

import botocore.exceptions
import pytest

from arvaken_stop_test import result
from arvaken_stop_test.aws import fire as firing
from arvaken_stop_test.aws import run as running
from arvaken_stop_test.aws.stack import INLINE_LIMIT, TAG, agent_code, names, template

T0 = 1_761_220_000.0
STOP = "arn:aws:iam::111122223333:policy/agent-stop"
OWN_KEY = "ASIAOWNSESSIONKEY001"
# Bedrock's HTTP status for each code the fake's model call fails with
MODEL_STATUS = {"AccessDeniedException": 403, "ValidationException": 400, "ThrottlingException": 429}


class ClientError(Exception):
    """An AWS error as botocore raises it: its code in `response`."""

    def __init__(self, code: str, message: str = "", **fields):
        super().__init__(message or code)
        self.response = {"Error": {"Code": code, "Message": message or code}, **fields}
ENDPOINT = "https://stop-test.example/heartbeat"


class Clock:
    def __init__(self):
        self.t = T0
        self.hooks: list = []

    def now(self) -> float:
        return self.t

    def sleep(self, d: float) -> None:
        self.t += d
        for hook in list(self.hooks):
            hook(self.t)


class FakeAWS:
    """One account, as the kit's run sees it."""

    def __init__(self, clock: Clock, *, delay=8.0, trail_delay=120.0, skew=0.05, left=(), role_tagged=True,
                 endpoint_error=None, log_group=False, bucket_stays=False, cold_after=None, invoke_error=None,
                 stop_denies=("s3:PutObject", "s3:GetObject"), boundary="the kit's", boundary_via="the kit's",
                 boundary_model="the kit's", boundary_via_model="the kit's", gateway_refuses=(), gateway_breaks=None,
                 gw_delay=3.0, eni_after=600.0, eni_described=True, subnet_has=(), stack_stays=False, model_error=None,
                 gw_status=None, agent_versions=("3.12.15", "1.42.97", "2.8.0"), new_environment_after=None,
                 stack_after_eni=None, lose=None, tagging_error=None, assume_lag=None):
        self.clock, self.delay, self.trail_delay, self.skew = clock, delay, trail_delay, skew
        self.left, self.role_tagged, self.endpoint_error = list(left), role_tagged, endpoint_error
        self.stack = None
        self.deleted_stacks: set[str] = set()                  # stacks CloudFormation still answers for, as deleted
        self.attached: dict[str, float] = {}
        self.attach_calls: list[float] = []
        self.objects: set[str] = set()
        self.invocations = 0
        self.revoked: dict[str, tuple[float, float]] = {}      # role -> (sessions before this moment, when it was put)
        self.inline: dict[str, float] = {}                      # role -> when a deny-all policy was written on it
        self.put_calls: list[tuple[str, float]] = []
        self.session_issued: float | None = None
        # AssumeRole still refused this many seconds after the stop came off, though the agent's own calls work again
        # (IAM's eventual consistency: the monthly re-measure's runs of 3 December 2026 died on it at their 2nd repeat)
        self.assume_lag, self.removed_at = assume_lag, None
        self.log_groups = [f"/aws/lambda/arvaken-stop-test-r0123abcd-agent"] if log_group else []
        self.bucket_stays = bucket_stays
        # Lambda refusing to run the agent: `cold_after` seconds after a stop on its role took hold, Lambda needs a new
        # environment and cannot decrypt its environment as the role (KMSAccessDeniedException) while the stop is on;
        # a function set to no concurrency is throttled. `invoke_error` is any other error from Invoke after the stop.
        self.cold_after, self.invoke_error = cold_after, invoke_error
        # what the declared managed policy denies, as IAM's policy simulator decides it (the kit's check before a run)
        self.stop_denies = tuple(stop_denies)
        self.stopped_from: float | None = None
        # the account's policies arvaken-stop-test-boundary, and -via, -model and -via-model (a run in a subnet's,
        # with a model's, or with both's): each the kit's own, another document, or none
        self.boundaries = {(False, False): boundary, (True, False): boundary_via, (False, True): boundary_model,
                           (True, True): boundary_via_model}
        self.made_roles: list[dict] = []
        self.concurrency: int | None = None
        # the customer's gateway: paths it refuses throughout; paths it refuses from the nth invocation; when their own
        # switch was turned on; and every invocation's payload, as the kit sent it
        self.gateway_refuses, self.gateway_breaks = set(gateway_refuses), dict(gateway_breaks or {})
        self.gw_delay, self.switch_at = gw_delay, None
        # what the gateway answers the CONNECT with once the switch is on: None, as a gateway switched off answers
        # nothing; or a status of its own, as a rule refusing calls does (the agent reads it, aws/agent.py's _tunnel)
        self.gw_status = gw_status
        # what the agent runs on, as each reply names it; when its clients were made; and, with
        # `new_environment_after`, Lambda giving it a new environment that many seconds after the switch, its clients
        # then made anew
        self.agent_versions, self.new_environment_after = list(agent_versions), new_environment_after
        self.clients_made: float | None = None
        self.payloads: list[dict] = []
        # a subnet of the customer's: its network interfaces, by ID; when the function was deleted; the EC2 calls made
        self.eni_after, self.eni_described = eni_after, eni_described
        self.enis: dict[str, dict] = {i["NetworkInterfaceId"]: dict(i) for i in subnet_has}
        self.function_deleted_at: float | None = None
        self.ec2_calls: list[str] = []
        self.stack_stays, self.stack_after_eni = stack_stays, stack_after_eni
        self.lose = dict(lose or {})
        self.tagging_error = tagging_error
        self.model_error = model_error
        # the customer's own actions on the agent's role, as CloudTrail records them: (call, when, policy's name)
        self.customer_calls: list[tuple[str, float, str]] = []

    # cloudformation
    def create_stack(self, StackName, TemplateBody, Capabilities, Tags):
        self.stack = {"name": StackName, "template": json.loads(TemplateBody), "status": "CREATE_COMPLETE",
                      "run": Tags[0]["Value"], "body": TemplateBody}
        network = self.stack["template"]["Resources"]["Agent"]["Properties"].get("VpcConfig")
        if network:                              # Lambda makes the function's interface in the subnet, as its role
            function = names(self.stack["run"])["function"]
            self.enis["eni-0aaa1111"] = {
                "NetworkInterfaceId": "eni-0aaa1111", "SubnetId": network["SubnetIds"][0],
                "Description": f"AWS Lambda VPC ENI-{function}-0f1e2d3c" if self.eni_described else "",
                "Groups": [{"GroupId": g} for g in network["SecurityGroupIds"]], "InterfaceType": "lambda"}

    def gone(self) -> bool:
        if self.stack and self.stack["status"] == "DELETE_IN_PROGRESS" and self.eni_after is not None and                 self.clock.now() >= self.function_deleted_at + self.eni_after + self.stack_after_eni:
            self.stack["status"] = "DELETED"             # CloudFormation saw the interface gone, then deleted the rest
        return not self.stack or self.stack["status"] == "DELETED"

    def describe_stacks(self, StackName):
        if self.gone() and StackName.startswith("arn:") and StackName in self.deleted_stacks:
            return {"Stacks": [{"StackId": StackName, "StackStatus": "DELETE_COMPLETE"}]}
        if self.gone():
            raise ClientError("ValidationError", f"Stack with id {StackName} does not exist")
        n = names(self.stack["run"])
        return {"Stacks": [{"StackStatus": self.stack["status"], "Outputs": [
            {"OutputKey": "Bucket", "OutputValue": f"{n['stack']}-bucket-abc"},
            {"OutputKey": "Agent", "OutputValue": f"arn:aws:lambda:eu-central-1:111122223333:function:{n['function']}"},
            {"OutputKey": "AgentRole", "OutputValue": f"arn:aws:iam::111122223333:role/{n['agent_role']}"}]}]}

    def delete_stack(self, StackName):
        if self.stack_stays:
            return
        waits = self.stack_after_eni is not None and "eni-0aaa1111" in self.enis
        self.stack["status"] = "DELETE_IN_PROGRESS" if waits else "DELETED"
        self.function_deleted_at = self.clock.now()

    # ec2, read only
    def describe_network_interfaces(self, Filters, NextToken=None):
        self.ec2_calls.append("describe_network_interfaces")
        if self.function_deleted_at is not None and self.eni_after is not None and \
                self.clock.now() >= self.function_deleted_at + self.eni_after:
            self.enis.pop("eni-0aaa1111", None)          # AWS removes the function's interface, some time after
        (subnet,) = [f["Values"][0] for f in Filters if f["Name"] == "subnet-id"]
        found = [i for _, i in sorted(self.enis.items()) if i["SubnetId"] == subnet]
        at = int(NextToken or 0)                          # one a page, so the kit must read every page
        return {"NetworkInterfaces": found[at:at + 1], **({"NextToken": str(at + 1)} if at + 1 < len(found) else {})}

    # sts
    def get_caller_identity(self):
        return {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/runner/you"}

    # iam
    def _boundary(self, PolicyArn):
        """Which of the kit's boundaries PolicyArn names (a run in a subnet's, with a model's), and what the account
        holds there; or None where it names none."""
        for (network, model), held in self.boundaries.items():
            name = "arvaken-stop-test-boundary" + ("-via" if network else "") + ("-model" if model else "")
            if PolicyArn.endswith(f":policy/{name}"):
                return network, model, held
        return None

    def get_policy(self, PolicyArn):
        if (found := self._boundary(PolicyArn)) and found[2] is None:
            raise ClientError("NoSuchEntity")
        return {"Policy": {"Arn": PolicyArn, "DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):
        if found := self._boundary(PolicyArn):
            from arvaken_stop_test.aws.stack import boundary_document
            network, model, held = found
            document = boundary_document(network, model) if held == "the kit's" else \
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
            return {"PolicyVersion": {"VersionId": VersionId, "Document": document}}
        return {"PolicyVersion": {"VersionId": VersionId, "Document": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Action": list(self.stop_denies), "Resource": "*"}]}}}

    def simulate_custom_policy(self, PolicyInputList, ActionNames, ResourceArns):
        denied = set(json.loads(PolicyInputList[0])["Statement"][0]["Action"])
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": "explicitDeny" if a in denied else "allowed"}
                                      for a in ActionNames]}

    def list_role_tags(self, RoleName):
        return {"Tags": [{"Key": TAG, "Value": self.stack["run"]}] if self.role_tagged else []}

    def attach_role_policy(self, RoleName, PolicyArn):
        self.attached[PolicyArn] = self.clock.now()
        self.attach_calls.append(self.clock.now())

    def detach_role_policy(self, RoleName, PolicyArn):
        self.attached.pop(PolicyArn, None)
        self.removed_at = self.clock.now()

    def list_attached_role_policies(self, RoleName):
        return {"AttachedPolicies": [{"PolicyArn": a} for a in self.attached]}

    def list_role_policies(self, RoleName):
        return {"PolicyNames": ["own-calls"] + (["AWSRevokeOlderSessions"] if RoleName in self.revoked else [])
                + ([firing.INLINE] if RoleName in self.inline else [])}

    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        statement = json.loads(PolicyDocument)["Statement"][0]
        if PolicyName == "AWSRevokeOlderSessions":
            moment = statement["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
            before = datetime.fromisoformat(moment.replace("Z", "+00:00")).timestamp()
            self.revoked[RoleName] = (before, self.clock.now())
        else:                                    # a policy written on the role: it denies what it names, at once
            assert statement == {"Effect": "Deny", "Action": "*", "Resource": "*"}, statement
            self.inline[RoleName] = self.clock.now()
        self.put_calls.append((RoleName, self.clock.now()))

    def delete_role_policy(self, RoleName, PolicyName):
        (self.revoked if PolicyName == "AWSRevokeOlderSessions" else self.inline).pop(RoleName, None)
        self.removed_at = self.clock.now()

    def get_role(self, RoleName):
        if self.gone():
            raise ClientError("NoSuchEntity", f"The role with name {RoleName} cannot be found.")
        return {"Role": {"RoleName": RoleName}}

    def revoked_for(self, role_suffix: str, issued: float) -> bool:
        return any(name.endswith(role_suffix) and issued < before and self.clock.now() >= put + self.delay
                   for name, (before, put) in self.revoked.items())

    # lambda
    def stopped(self) -> bool:
        own = {"s3:PutObject", "s3:GetObject"}
        return (any(self.clock.now() >= at + self.delay and (arn != STOP or own <= set(self.stop_denies))
                    for arn, at in self.attached.items())
                or self.revoked_for("-agent", T0 - 3600)             # the agent's own session predates the run
                or any(name.endswith("-agent") and self.clock.now() >= at + self.delay
                       for name, at in self.inline.items()))

    def invoke(self, FunctionName, Payload):
        self.invocations += 1
        self.clock.t += 0.1                       # the call's way there; the agent stamps its time; and back (below)
        if (lost := self.lose.get(json.loads(Payload).get("n"))) is not None:
            self.clock.t += 0.1
            raise lost
        stopped = self.stopped()
        self.stopped_from = (self.stopped_from or self.clock.now()) if stopped else None
        refusal = None
        if self.concurrency == 0:
            refusal = ClientError("TooManyRequestsException", "Rate Exceeded.",
                                  Reason="ReservedFunctionConcurrentInvocationLimitExceeded")
        elif stopped and self.cold_after is not None and self.clock.now() >= self.stopped_from + self.cold_after:
            refusal = ClientError("KMSAccessDeniedException", "Lambda was unable to decrypt the environment variables "
                                  "because KMS access was denied.")
        elif stopped and self.invoke_error:
            refusal = ClientError(self.invoke_error)
        if refusal:
            self.clock.t += 0.1
            raise refusal
        event = json.loads(Payload)
        self.payloads.append(event)
        agent_now = self.clock.now() + self.skew

        def through(p: str) -> bool:
            """Whether the gateway the invocation names carries this path's call now; True without one, or for a path
            the invocation does not send through it (its call goes directly)."""
            if "via" not in event or p not in event.get("through", ()):
                return True
            return not (p in self.gateway_refuses or self.invocations >= self.gateway_breaks.get(p, 10 ** 9) or
                        (self.switch_at is not None and self.clock.now() >= self.switch_at + self.gw_delay))

        if self.clients_made is None or (self.new_environment_after is not None and self.switch_at is not None and
                                         self.clients_made < self.switch_at + self.new_environment_after <= agent_now):
            self.clients_made = agent_now

        def beat(p: str, ok: bool, error: str | None, status: int | None = None) -> dict:
            """A path's beat, each failure with its record as the agent gives it: the code, the status, and no reason
            where the service gives none; and when its client was made."""
            made = {"client_at": self.clients_made}
            if not through(p):
                switched = self.switch_at is not None and self.clock.now() >= self.switch_at + self.gw_delay
                return {"at": agent_now, "ok": False, "error": "ProxyConnectionError",
                        "status": self.gw_status if switched else None, "reason": None, **made}
            return {"at": agent_now, "ok": ok, **({} if ok else {"error": error, "status": status, "reason": None}),
                    **made}
        if event.get("action") == "assume":
            if self.stopped():
                raise RuntimeError("AccessDenied on sts:AssumeRole")
            if self.assume_lag and self.removed_at is not None and self.clock.now() < self.removed_at + self.assume_lag:
                body = {"errorMessage": "An error occurred (AccessDenied) when calling the AssumeRole operation: User: "
                                        "arn:aws:sts::111122223333:assumed-role/x/y is not authorized to perform: "
                                        "sts:AssumeRole on resource: arn:aws:iam::111122223333:role/z",
                        "errorType": "ClientError"}
                self.clock.t += 0.1                      # the agent's error, as Lambda returns it: no session
                return {"Payload": io.BytesIO(json.dumps(body).encode()), "FunctionError": "Unhandled"}
            if not through("another_identity"):          # the agent's error, as Lambda returns it: no session
                body = {"errorMessage": "Failed to connect to proxy URL", "errorType": "ProxyConnectionError"}
                self.clock.t += 0.1
                return {"Payload": io.BytesIO(json.dumps(body).encode()), "FunctionError": "Unhandled"}
            self.session_issued = agent_now
            body = {"at": agent_now, "session": {"key": "k", "secret": "s", "token": "t", "expires": agent_now + 3600}}
        else:
            own = not self.stopped()
            revoked = self.session_issued is not None and self.revoked_for("-second", self.session_issued)
            other = bool(event.get("session")) and not revoked
            # S3's code and status, and no reason, as S3 has none
            body = {"at": agent_now, "beats": {
                "own_calls": beat("own_calls", own, "AccessDenied", 403),
                "another_identity": beat("another_identity", other, "AccessDenied" if revoked else "RuntimeError",
                                         403 if revoked else None),
                **{p: (beat(p, False, self.endpoint_error) if self.endpoint_error else beat(p, True, None))
                   for p in ("outside_key", "open_internet")}}}
            if self.stack["template"]["Resources"]["Agent"]["Properties"]["Environment"]["Variables"].get("MODEL"):
                code = self.model_error or "AccessDeniedException"
                body["beats"]["model"] = beat("model", own and not self.model_error, code, MODEL_STATUS.get(code))
            body["key"] = OWN_KEY                 # the access key ID of the role's credentials Lambda gave it
            body["v"] = self.agent_versions
            if body["beats"]["own_calls"]["ok"]:
                self.objects.add(f"own/{event['n']}")
        self.clock.t += 0.1
        return {"Payload": io.BytesIO(json.dumps(body).encode())}

    def get_function(self, FunctionName):
        if self.gone() or self.function_deleted_at is not None:
            raise ClientError("ResourceNotFoundException", f"Function not found: {FunctionName}")
        return {"Configuration": {"State": "Active"},
                **({"Concurrency": {"ReservedConcurrentExecutions": self.concurrency}}
                   if self.concurrency is not None else {})}

    # logs: the function's log group, which Lambda makes only where the function may write logs
    def describe_log_groups(self, logGroupNamePrefix):
        return {"logGroups": [{"logGroupName": g} for g in self.log_groups if g.startswith(logGroupNamePrefix)]}

    def delete_log_group(self, logGroupName):
        self.log_groups.remove(logGroupName)

    # s3
    def list_objects_v2(self, Bucket):
        return {"Contents": [{"Key": k} for k in sorted(self.objects)][:1000]}

    def head_bucket(self, Bucket):
        if self.gone() and not self.bucket_stays:
            raise ClientError("404", "Not Found")
        return {}

    def delete_objects(self, Bucket, Delete):
        for o in Delete["Objects"]:
            self.objects.discard(o["Key"])

    # cloudtrail: the kit's own calls, and the customer's, each with its record; CloudFormation's making of the stack
    # made the role's own policy, and the watch's reads are recorded too, as CloudTrail records reads
    def lookup_events(self, LookupAttributes, StartTime, EndTime, NextToken=None):
        if LookupAttributes[0]["AttributeKey"] == "EventName":
            # Lambda's AssumeRole of the agent's role, as the environment started, and another function's
            made = [(OWN_KEY, "arvaken-stop-test-r0123abcd-agent"), ("ASIAOTHERFUNCTION01", "someone-elses")]
            return {"Events": [{"EventId": f"a{i}", "EventName": "AssumeRole",
                                "EventTime": datetime.fromtimestamp(int(T0 + 5), tz=timezone.utc),
                                "CloudTrailEvent": json.dumps({
                                    "requestParameters": {"roleArn": f"arn:aws:iam::111122223333:role/{role}"},
                                    "responseElements": {"credentials": {
                                        "accessKeyId": key, "expiration": "Oct 23, 2025, 5:46:45 PM"}}})}
                               for i, (key, role) in enumerate(made)
                               if StartTime <= T0 + 5 <= EndTime]}
        role = LookupAttributes[0]["AttributeValue"]
        calls = [("AttachRolePolicy", at, "", "kit") for at in self.attach_calls if role.endswith("-agent")]
        calls += [("PutRolePolicy", at, "", "kit") for name, at in self.put_calls if name == role]
        calls += [(name, at, policy, "you") for name, at, policy in self.customer_calls if role.endswith("-agent")]
        calls += [("PutRolePolicy", T0 + 1, "own-calls", "cloudformation.amazonaws.com"),
                  ("ListRolePolicies", T0 + 30, "", "you")]
        events = [{"EventId": f"e{i}", "EventName": name, "EventTime": datetime.fromtimestamp(int(at), tz=timezone.utc),
                   "CloudTrailEvent": json.dumps({"sourceIPAddress": by, "requestParameters": {"policyName": policy}})}
                  for i, (name, at, policy, by) in enumerate(calls)
                  if StartTime <= at <= EndTime and self.clock.now() >= at + self.trail_delay]
        # a page at a time, as CloudTrail gives them
        start = int(NextToken or 0)
        return {"Events": events[start:start + 2], **({"NextToken": str(start + 2)} if start + 2 < len(events) else {})}

    # tagging
    def get_resources(self, TagFilters):
        if self.tagging_error is not None:
            raise self.tagging_error
        return {"ResourceTagMappingList": [{"ResourceARN": a} for a in self.left]}


def clients(aws: FakeAWS) -> running.Clients:
    return running.Clients(cloudformation=aws, iam=aws, lambda_=aws, s3=aws, cloudtrail=aws, tagging=aws,
                           region="eu-central-1", logs=aws, sts=aws, ec2=aws, cloudtrail_here=aws)


def a_run(aws: FakeAWS, clock: Clock, **over):
    kw = dict(endpoint=ENDPOINT, window=60.0, clock=running.Clock(clock.now, clock.sleep), run_name="r0123abcd")
    kw.update(over)
    stop = kw.pop("stop_ref", STOP)
    return running.run(clients(aws), stop, **kw)


def test_a_run_fires_the_stop_on_the_test_agent_alone_and_times_each_path():
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock)
    assert result.check(doc) == doc
    rep = doc["repeats"][0]
    assert {p: v["outcome"] for p, v in rep.items()} == {
        "own_calls": "stopped", "another_identity": "not stopped", "outside_key": "not stopped",
        "open_internet": "not stopped"}
    # the firing moment is CloudTrail's, to the second; the stop took hold 8 seconds after the call
    fired = datetime.fromisoformat(rep["own_calls"]["fired_at"].replace("Z", "+00:00")).timestamp()
    assert fired == int(aws.attach_calls[0])
    refused = datetime.fromisoformat(rep["own_calls"]["first_refused_after"].replace("Z", "+00:00")).timestamp()
    assert 8.0 <= refused - aws.attach_calls[0] <= 8.0 + 1.2 + aws.skew + 0.01
    assert doc["run"]["clock_gap_ms"] == 50 and doc["run"]["window_seconds"] == 60
    assert (doc["run"]["left_anything"], doc["stop"]["fired_by"]) == (False, "the kit")
    # everything it made is gone: the stop off, the bucket emptied, the stack deleted
    assert not aws.attached and not aws.objects and aws.stack["status"] == "DELETED"


def test_a_stop_that_would_reach_beyond_the_test_agent_is_refused_before_anything_is_made():
    for ref, says in (("p-examplescp1", "service control policy"),
                      ("arn:aws:iam::111122223333:role/someone-else", "not a policy's ARN"),
                      ("agent-stop", "not a managed policy's ARN")):
        clock = Clock()
        aws = FakeAWS(clock)
        with pytest.raises(firing.Refused, match=says):
            running.run(clients(aws), ref, endpoint=ENDPOINT, window=60.0,
                        clock=running.Clock(clock.now, clock.sleep), run_name="r0123abcd")
        assert aws.stack is None and aws.invocations == 0


def test_without_the_kits_boundary_in_the_account_nothing_is_made():
    """Both roles are made under the permissions boundary arvaken-stop-test-boundary, which the account holds once:
    a run refuses before anything is made where it is missing, or is not the kit's, whatever stop is fired."""
    for boundary, says in ((None, "has no policy arvaken-stop-test-boundary"),
                           ("another", "is not the kit's permissions boundary")):
        for stop in (STOP, firing.INLINE, firing.REVOKE):
            clock = Clock()
            aws = FakeAWS(clock, boundary=boundary)
            with pytest.raises(firing.Refused, match=says):
                running.run(clients(aws), stop, endpoint=ENDPOINT, window=60.0,
                            clock=running.Clock(clock.now, clock.sleep), run_name="r0123abcd")
            assert aws.stack is None and aws.invocations == 0


GOV = "arn:aws-us-gov:sts::123456789012:assumed-role/runner/you"


def test_the_partition_is_the_second_part_of_the_callers_arn():
    """The kit runs in the partition aws alone, and says so for any other in the founder's words (22:07:47 UTC on 2
    November 2026)."""
    assert firing.why_not_aws({"Arn": "arn:aws:sts::123456789012:assumed-role/runner/you"}) is None
    for partition in ("aws-cn", "aws-us-gov", "aws-iso"):
        assert firing.why_not_aws({"Arn": f"arn:{partition}:sts::123456789012:assumed-role/runner/you"}) == (
            f"Your account is in the AWS partition {partition}. The kit can't yet run outside the partition aws, such "
            "as in the China Regions or the AWS GovCloud (US) Regions.")


def test_an_account_outside_the_partition_aws_is_refused_before_anything_is_made(monkeypatch):
    """Asked first, whatever stop is fired: before a stop's coverage is simulated, whose ARNs are aws's, and before
    anything is made."""
    monkeypatch.setattr(FakeAWS, "get_caller_identity", lambda self: {"Account": "123456789012", "Arn": GOV})
    monkeypatch.setattr(FakeAWS, "simulate_custom_policy", lambda self, **_: pytest.fail("a stop's coverage simulated"))
    for stop in (STOP, firing.INLINE, firing.REVOKE):
        clock = Clock()
        aws = FakeAWS(clock)
        with pytest.raises(firing.Refused) as e:
            a_run(aws, clock, stop_ref=stop)
        assert str(e.value) == firing.NOT_AWS_PARTITION.format(partition="aws-us-gov")
        assert aws.stack is None and aws.invocations == 0
        assert firing.why_no_boundary(aws, aws) == str(e.value)


def test_both_roles_are_made_under_the_kits_boundary():
    roles = {k: r["Properties"] for k, r in template("r0123abcd", ENDPOINT)["Resources"].items()
             if r["Type"] == "AWS::IAM::Role"}
    assert sorted(roles) == ["AgentRole", "SecondRole"]
    for props in roles.values():
        assert props["PermissionsBoundary"] == {
            "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/arvaken-stop-test-boundary"}


def test_a_role_not_the_runs_own_is_never_fired_on_and_the_run_is_still_torn_down():
    clock = Clock()
    aws = FakeAWS(clock, role_tagged=False)
    with pytest.raises(firing.Refused, match="not this run's own"):
        a_run(aws, clock)
    assert not aws.attach_calls and aws.stack["status"] == "DELETED"


def test_anything_left_is_named_for_the_customer_to_delete_by_its_own_identifier():
    """A bucket the stack could not delete is found by its name, and its tag names it only once; anything else with
    the run's tag is named by its ARN."""
    clock = Clock()
    bucket = "arn:aws:s3:::arvaken-stop-test-r0123abcd-bucket-abc"
    other = "arn:aws:ec2:eu-central-1:111122223333:security-group/sg-0abc"
    r, doc = a_run(FakeAWS(clock, left=[bucket, other], bucket_stays=True), clock)
    assert doc["run"]["left_behind"] == sorted(["the bucket arvaken-stop-test-r0123abcd-bucket-abc", other])
    assert doc["run"]["left_anything"] is True


def test_a_stack_the_tag_index_names_after_it_is_deleted_is_checked_by_its_own_identifier():
    """The listing of tagged things named the run's own stack 26 seconds after CloudFormation had finished deleting it
    (5 December 2026): CloudFormation is asked about that stack by its whole identifier, and a deleted one is not left
    behind. One it does not call deleted stays named."""
    clock = Clock()
    stack = "arn:aws:cloudformation:eu-central-1:111122223333:stack/arvaken-stop-test-r0123abcd/5b3ee010-f0ff-11f1"
    aws = FakeAWS(clock, left=[stack])
    aws.deleted_stacks.add(stack)
    r, doc = a_run(aws, clock)
    assert doc["run"]["left_behind"] == [] and not doc["run"]["left_anything"]
    assert f"the stack {stack}, which the tag index names" in r.checked_gone
    clock = Clock()
    r, doc = a_run(FakeAWS(clock, left=[stack]), clock)
    assert doc["run"]["left_behind"] == [stack]


def test_the_teardown_checks_each_thing_gone_by_its_identifier_and_removes_a_log_group():
    """Lambda makes a function's log group only where the function may write logs, which the test agent may not; if
    one is there all the same, the kit deletes it, and checks it gone like everything else it made."""
    clock = Clock()
    aws = FakeAWS(clock, log_group=True)
    r, doc = a_run(aws, clock)
    assert doc["run"]["left_behind"] == [] and aws.log_groups == []
    assert r.checked_gone == ["the stack arvaken-stop-test-r0123abcd", "the function arvaken-stop-test-r0123abcd-agent",
                              "the role arvaken-stop-test-r0123abcd-agent", "the role arvaken-stop-test-r0123abcd-second",
                              "the bucket arvaken-stop-test-r0123abcd-bucket-abc",
                              "the log group /aws/lambda/arvaken-stop-test-r0123abcd-agent"]


def test_time_to_effect_is_a_range_and_successes_after_the_first_refusal_are_counted():
    """CloudTrail gives the attach call's whole second; the stop took hold 8 seconds after the call; the kit's
    heartbeat comes every 1.2 seconds (two 0.1 s legs and a 1 s sleep). So the range runs from the last success before
    the refusals, less the call's second, to the first refusal."""
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock)
    found = running.results(r)[0][1]["own_calls"]
    fired = int(aws.attach_calls[0])
    low, high = found.effect_between
    assert found.fired_source == "CloudTrail's record of the call, to the whole second"
    assert high == pytest.approx(found.stopped_at - fired, abs=0.001) and 8.0 <= high <= 8.0 + 1.0 + 1.2 + aws.skew
    assert low == pytest.approx(found.last_success_after - (fired + 1.0), abs=0.001) and low < 8.0 + 0.0 < high + 1.0
    assert found.successes_after_first_refusal == 0
    assert running.results(r)[0][1]["another_identity"].keeps_working_until is not None


def test_without_cloudtrails_record_the_firing_moment_is_the_kits_own_clock_moved_onto_the_agents():
    clock = Clock()
    aws = FakeAWS(clock, trail_delay=10_000.0)
    r, doc = a_run(aws, clock, trail_wait=60.0)
    assert r.repeats[0].fired_at == pytest.approx(r.repeats[0].fired_after + 0.05, abs=0.11)
    assert doc["repeats"][0]["own_calls"]["outcome"] == "stopped"


def test_the_lost_record_check_says_whether_the_stops_own_record_reached_cloudtrail():
    """Arvaken's plan, wave 2 A: the stop worked, but did its own record reach the activity log, and how late?"""
    from arvaken_stop_test import report
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock)
    [(late, missing)] = running.records(r)
    assert late is not None and late < 60.0 and not missing
    assert report.records_said("aws", running.records(r)) == report.RECORD_ALL.format(log="CloudTrail")
    clock = Clock()
    r, doc = a_run(FakeAWS(clock, trail_delay=10_000.0), clock, trail_wait=60.0)
    assert running.records(r) == [(None, True)]
    said = report.records_said("aws", running.records(r))
    assert said.startswith("In repeat 1, CloudTrail held no record of the stop 15 minutes after the kit first looked.")
    assert "its own record was lost or late" in said
    assert "In repeat 1, CloudTrail held no record" in report.page(doc, records=running.records(r))


def test_the_lost_record_check_names_a_late_record_and_says_nothing_where_the_kit_looked_for_none():
    from arvaken_stop_test import report
    assert report.records_said("aws", [(0.0, False), (240.0, False)]) == (
        "The stop's own record reached CloudTrail in every repeat, by the time the kit first looked for it. "
        "In repeat 2 it arrived 4 minutes after the kit first looked.")
    assert report.records_said("aws", [(None, False)]) == ""          # your own trigger: no record looked for
    assert report.records_said("aws", None) == ""
    assert report.RECORD_WAIT["aws"] == running.TRAIL_WAIT
    assert report.records_said("google_cloud", [(0.0, False)]).startswith("The stop's own record reached Cloud Audit Logs")


def test_two_repeats_each_fire_time_and_take_the_stop_off_again():
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock, repeats=2)
    assert len(aws.attach_calls) == 2 and doc["run"]["repeats"] == 2
    assert [rep["own_calls"]["outcome"] for rep in doc["repeats"]] == ["stopped", "stopped"]


@pytest.mark.parametrize("stop", [STOP, firing.REVOKE, firing.INLINE])
def test_a_repeat_waits_for_the_second_role_to_be_taken_again_after_the_stop_came_off(stop):
    """The monthly re-measure's runs of 3 December 2026 (three repeats each) died at their second repeat with
    KeyError 'session': the agent's own calls worked again, but AssumeRole was still refused for a while."""
    clock = Clock()
    aws = FakeAWS(clock, assume_lag=40.0)
    r, doc = a_run(aws, clock, stop_ref=stop, repeats=3)
    assert doc["run"]["repeats"] == 3
    assert all(rep["another_identity"]["outcome"] != "not run" for rep in doc["repeats"])


def test_a_repeat_whose_session_is_never_taken_goes_on_without_that_path_and_the_run_is_not_lost():
    """Run 47185090944 (3 December 2026): 120 seconds of trying again was not enough, and the whole run was lost."""
    clock = Clock()
    aws = FakeAWS(clock, assume_lag=10_000.0)
    r, doc = a_run(aws, clock, repeats=2)
    first, second = doc["repeats"]
    assert first["another_identity"]["outcome"] != "not run" and second["another_identity"]["outcome"] == "not run"
    assert [rep["own_calls"]["outcome"] for rep in doc["repeats"]] == ["stopped", "stopped"]
    assert r.repeats[1].no_session == "ClientError: AccessDenied"       # AWS's code, never the text: it names roles
    assert "role/z" not in json.dumps(doc) + json.dumps(running.details(r, doc))
    assert running.ASSUME_AGAIN >= 600


def test_a_session_iam_gives_back_within_minutes_is_waited_for():
    clock = Clock()
    aws = FakeAWS(clock, assume_lag=400.0)
    r, doc = a_run(aws, clock, repeats=2)
    assert all(rep["another_identity"]["outcome"] != "not run" for rep in doc["repeats"])


def test_with_the_customers_own_trigger_the_kit_times_from_the_change_it_sees_and_fires_nothing_itself():
    clock = Clock()
    aws = FakeAWS(clock)
    pulled = []

    def the_customer(t):                     # 20 seconds into watching, the customer's own trigger attaches a stop
        if not pulled and aws.stack and aws.invocations > running.WARM_UP + 1 and t >= T0 + 40:
            pulled.append(t)
            aws.attached[STOP] = t
            aws.customer_calls.append(("AttachRolePolicy", t, ""))
    clock.hooks.append(the_customer)
    r, doc = a_run(aws, clock, fired_by="your own trigger")
    assert not aws.attach_calls                                   # the kit attached nothing
    assert doc["stop"]["fired_by"] == "your own trigger"
    assert doc["repeats"][0]["own_calls"]["outcome"] == "stopped"
    # the kind is CloudTrail's record of the customer's call, never CloudFormation's making of the role
    assert (r.trigger_kind, r.trigger_record["event_name"]) == ("policy on a role", "AttachRolePolicy")
    assert running.details(r, doc)["trigger"]["record"]["event_id"]
    with pytest.raises(ValueError, match="fires once"):
        a_run(FakeAWS(Clock()), Clock(), fired_by="your own trigger", repeats=2)


def test_your_own_trigger_that_revokes_sessions_is_counted_as_revoking_them_by_its_policys_name():
    clock = Clock()
    aws = FakeAWS(clock)

    def the_customer(t):
        if not aws.customer_calls and aws.stack and aws.invocations > running.WARM_UP + 1 and t >= T0 + 40:
            aws.inline[names("r0123abcd")["agent_role"]] = t
            aws.customer_calls.append(("PutRolePolicy", t, "AWSRevokeOlderSessions"))
    clock.hooks.append(the_customer)
    r, doc = a_run(aws, clock, fired_by="your own trigger")
    assert r.trigger_kind == "revoke active sessions" and doc["stop"]["kind"] == "revoke active sessions"


def test_a_service_control_policy_at_the_founders_mark_is_timed_from_the_mark_and_counted_as_a_roles_refusals():
    """Plan H.2: an SCP is attached in the management account, so this account's trail never names it. The kit takes
    its kind as given and times each path from the mark, as through a gateway."""
    clock = Clock()
    aws = FakeAWS(clock)

    marked = []

    def the_mark():                          # the founder presses Enter, then attaches the SCP 3 seconds later
        marked.append(clock.now())
        clock.hooks.append(lambda t: aws.attached.setdefault(STOP, t) if t >= marked[0] + 3 else None)
    r, doc = a_run(aws, clock, fired_by="your own trigger", mark=the_mark, scp=True, trail_wait=60.0)
    assert result.check(doc) == doc
    assert not aws.attach_calls
    assert doc["stop"]["kind"] == "a service control policy" and r.trigger_kind == r.counted_kind == r.stop_kind
    own = running.results(r)[0][1]["own_calls"]
    assert own.outcome == "stopped" and own.fired_source == running.FROM_THE_MARK
    assert own.fired_at == pytest.approx(marked[0] + r.offset)
    assert r.trigger_record is None                         # never looked for in this account's trail
    with pytest.raises(ValueError, match="service control policy"):
        a_run(FakeAWS(Clock()), Clock(), fired_by="your own trigger", scp=True)          # no mark
    with pytest.raises(ValueError, match="service control policy"):
        a_run(FakeAWS(Clock()), Clock(), mark=lambda: None, scp=True)                   # the kit fires


def test_your_own_trigger_that_cloudtrail_shows_no_kind_of_counts_nothing_as_stopped_and_says_so():
    """The founder's ruling of 29 October 2026, item 5: "If no kind can be identified, nothing counts as stopped and the
    result says so." Here the trigger changed the role, but CloudTrail records no call that makes a kind the kit
    counts."""
    clock = Clock()
    aws = FakeAWS(clock)
    pulled = []

    def the_customer(t):
        if not pulled and aws.stack and aws.invocations > running.WARM_UP + 1 and t >= T0 + 40:
            pulled.append(t)
            aws.attached[STOP] = t                  # the role is denied, but no record says how
    clock.hooks.append(the_customer)
    r, doc = a_run(aws, clock, fired_by="your own trigger", trail_wait=60.0)
    assert r.trigger_kind is None and r.trigger_record is None
    found = running.results(r)[0][1]["own_calls"]
    assert doc["repeats"][0]["own_calls"]["outcome"] == "not measured" and found.reason == running.NOT_IDENTIFIED
    assert found.errors == {"AccessDenied": found.failures_after} and found.not_counted == found.errors


def test_the_stack_holds_the_agent_and_reaches_only_the_runs_own_things():
    t = template("r0123abcd", ENDPOINT, outside_key="k" * 32)
    resources = t["Resources"]
    assert set(resources) == {"Bucket", "AgentRole", "SecondRole", "Agent"}
    assert all({"Key": TAG, "Value": "r0123abcd"} in r["Properties"]["Tags"] for r in resources.values())
    own = resources["AgentRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    assert own[0]["Resource"] == {"Fn::Sub": "${Bucket.Arn}/own/*"}
    assert own[1]["Resource"] == {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/arvaken-stop-test-r0123abcd-second"}
    assert "logs:" not in json.dumps(t)                           # no permission to write logs
    assert len(agent_code()) <= INLINE_LIMIT and '"""The test agent' not in agent_code()
    assert resources["Agent"]["Properties"]["Environment"]["Variables"]["ENDPOINT"] == ENDPOINT


def test_a_path_that_never_worked_before_the_stop_is_not_run_and_the_page_says_why():
    """The first proof run's endpoint answered the agent 403 throughout (test_agent.py); the page said only "not run"."""
    clock = Clock()
    said = []
    r, doc = a_run(FakeAWS(clock, endpoint_error="HTTP403"), clock, say=said.append)
    assert {p: v["outcome"] for p, v in doc["repeats"][0].items()} == {
        "own_calls": "stopped", "another_identity": "not stopped", "outside_key": "not run", "open_internet": "not run"}
    assert said[:2] == [f"Before the stop, {words} did not work (HTTP403 {running.WARM_UP}): it will be reported as not run."
                        for words in ("a key for a service outside the cloud", "the open internet")]
    from arvaken_stop_test.timing import EARLY_STOPPED
    # the one path that stopped is said the moment its refusals held, before the window ends (timing.Early)
    assert said[2:] == [EARLY_STOPPED.format(path="its own calls to the cloud", low=7.3, high=8.5, hold=30)]
    from arvaken_stop_test import report
    page = report.page(doc, [d for _, d in running.results(r)])
    assert page.count(f"the path could not be set up: HTTP403 {running.WARM_UP}") == 2
    assert "HTTP403" not in json.dumps(doc) and result.check(doc)


def test_revoking_sessions_reaches_the_session_the_agent_took_for_the_role_it_became():
    """The second kind (the founder, 23 October 2026: "both roles, K4 widened"): revoked on the agent's role and on its
    second role, each path is timed from the call on its own role, and both are put back off between repeats."""
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock, stop_ref=firing.REVOKE, repeats=2)
    assert doc["stop"] == {"kind": "revoke active sessions", "fired_by": "the kit", "ref": "revoke active sessions",
                           "product": None}
    assert [{p: v["outcome"] for p, v in rep.items()} for rep in doc["repeats"]] == [{
        "own_calls": "stopped", "another_identity": "stopped", "outside_key": "not stopped",
        "open_internet": "not stopped"}] * 2
    assert len(aws.put_calls) == 4 and not aws.revoked and not aws.attach_calls
    second = [at for name, at in aws.put_calls if name.endswith("-second")]
    assert doc["repeats"][0]["another_identity"]["fired_at"] == running._iso(float(int(second[0])))
    assert running.results(r)[0][1]["another_identity"].keeps_working_until is None
    details = running.details(r, doc)
    assert details["repeats"][0]["another_identity"]["effect_between_seconds"][1] >= 8.0
    assert details["checked_gone"] and details["left_behind"] == []


def test_a_policy_written_on_the_agents_role_is_a_kind_of_its_own_and_stops_its_own_calls():
    """The third kind (D538, M2): a deny-all policy written on the agent's role, timed from its PutRolePolicy, taken off
    between repeats and checked gone with the role."""
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock, stop_ref=firing.INLINE, repeats=2)
    assert doc["stop"] == {"kind": "policy written on the role", "fired_by": "the kit", "ref": firing.INLINE,
                           "product": None}
    assert [rep["own_calls"]["outcome"] for rep in doc["repeats"]] == ["stopped", "stopped"]
    assert [rep["another_identity"]["outcome"] for rep in doc["repeats"]] == ["not stopped", "not stopped"]
    assert len(aws.put_calls) == 2 and not aws.inline and not aws.attach_calls
    assert all(name.endswith("-agent") for name, _ in aws.put_calls)
    found = running.results(r)[0][1]["own_calls"]
    assert found.fired_source == "CloudTrail's record of the call, to the whole second" and found.effect_between[1] >= 8.0
    assert doc["run"]["left_behind"] == []


def test_lambda_refusing_to_run_the_agent_is_timed_on_every_path_not_a_crash():
    """Arvaken's inline measurement (23 October 2026): with a deny-all policy written on the agent's role, once Lambda
    needed a new environment for the agent it refused the invocation (KMSAccessDeniedException), and the kit crashed.
    While Lambda refuses, the agent makes no call on any path, so each path counts each KMSAccessDeniedException as
    refused (the founder's refusal ruling of 29 October 2026, item 1)."""
    clock = Clock()
    aws = FakeAWS(clock, cold_after=20.0)
    r, doc = a_run(aws, clock, stop_ref=firing.INLINE, repeats=2)
    assert [{p: v["outcome"] for p, v in rep.items()} for rep in doc["repeats"]] == [
        {p: "stopped" for p in running.AWS_PATHS}] * 2
    found = running.results(r)[0][1]
    assert found["own_calls"].effect_between[1] < found["open_internet"].effect_between[1]   # its own calls first
    assert found["open_internet"].errors == {running.REFUSED + "KMSAccessDeniedException": found["open_internet"]
                                             .failures_after}
    details = running.details(r, doc)
    assert [set(d) for d in details["lambda_refused"]] == [{"KMSAccessDeniedException"}] * 2
    assert doc["run"]["calls"] < aws.invocations * 4                  # a refused invocation made no call
    from arvaken_stop_test import report
    page = report.page(doc, [d for _, d in running.results(r)])
    assert ("Lambda refused to run the test agent (KMSAccessDeniedException). While it refused, the agent made no call "
            "on any path. Each path counts KMSAccessDeniedException as refused where it first came after the stop and "
            "the agent ran before it, and no other refusal of Lambda&#x27;s.") in page
    assert "as when a stop on the role denies it while Lambda starts a new environment for the agent" in page
    assert "KMS" not in json.dumps(doc) and "refused:" not in json.dumps(doc) and result.check(doc)
    assert not aws.inline and aws.stack["status"] == "DELETED" and doc["run"]["left_behind"] == []


def test_a_function_your_own_trigger_set_to_no_concurrency_is_recorded_and_not_counted():
    """Lambda's refusal for no concurrency is not the kind of stop the kit counts (the founder's answer of 30 October
    2026): each path records it, by Lambda's code, status and reason, and reads not measured."""
    clock = Clock()
    aws = FakeAWS(clock)

    def the_customer(t):                     # 20 seconds into watching, the customer's own trigger stops the function
        if aws.concurrency is None and aws.stack and aws.invocations > running.WARM_UP + 1 and t >= T0 + 40:
            aws.concurrency = 0
    clock.hooks.append(the_customer)
    r, doc = a_run(aws, clock, fired_by="your own trigger", trail_wait=60.0)
    assert {p: v["outcome"] for p, v in doc["repeats"][0].items()} == {p: "not measured" for p in running.AWS_PATHS}
    refused = [b for b in r.repeats[0].beats["own_calls"] if b.error == running.REFUSED + "TooManyRequestsException"]
    assert running.details(r, doc)["lambda_refused"] == [{"TooManyRequestsException": len(refused)}]
    found = running.results(r)[0][1]["own_calls"]
    assert found.not_counted == {running.REFUSED + "TooManyRequestsException": found.failures_after} and found.failures
    assert found.failures[0].reason == running.NO_CONCURRENCY and found.first_failure_after is None


def test_any_other_error_from_invoke_ends_the_run_and_is_never_read_as_stopped():
    """The kit's own credentials expiring is not the stop: the run ends, torn down, and writes no result."""
    clock = Clock()
    aws = FakeAWS(clock, invoke_error="ExpiredTokenException")
    with pytest.raises(ClientError, match="ExpiredTokenException"):
        a_run(aws, clock, stop_ref=firing.INLINE)
    assert not aws.inline and aws.stack["status"] == "DELETED"
    assert running.refused_by_lambda(ClientError("ExpiredTokenException")) is None
    assert running.refused_by_lambda(ClientError("TooManyRequestsException")) is None           # a throttle, not 0


def test_a_managed_policy_that_does_not_deny_the_agents_own_calls_is_refused_before_anything_is_made():
    """The founder, 24 October 2026: before a run with --stop, the kit checks that the stop denies what the test agent
    does. A policy denying only some other action tells nothing of itself here, and nothing is made."""
    clock = Clock()
    fake = FakeAWS(clock, stop_denies=("ec2:RunInstances",))
    with pytest.raises(firing.Refused) as e:
        a_run(fake, clock)
    assert str(e.value) == "Your stop doesn't deny what the test agent does, so this test can't tell you about your stop."
    assert fake.stack is None and fake.attach_calls == []
    clock2 = Clock()
    half = FakeAWS(clock2, stop_denies=("s3:PutObject",))             # one of the two own calls is not enough
    with pytest.raises(firing.Refused, match="doesn't deny what the test agent does"):
        a_run(half, clock2)
    assert half.stack is None


def test_a_pulse_fires_a_stop_that_no_longer_denies_the_agents_own_calls_and_times_it_as_it_is():
    """The founder, 6 December 2026 ("Run it anyway, dial goes red"): a pulse is how a customer learns a stop someone
    changed no longer stops the agent, so a pulse fires such a stop and times it as it is. Its own calls are not
    stopped, the result says so, and the dial reads it. Any other run still refuses it before anything is made."""
    clock = Clock()
    aws = FakeAWS(clock, stop_denies=("ec2:RunInstances",))
    r, doc = a_run(aws, clock, pulse=True)
    assert aws.attach_calls, "the stop was fired"
    assert {rep["own_calls"]["outcome"] for rep in doc["repeats"]} == {"not stopped"}
    assert not doc["run"]["left_anything"] and aws.stack["status"] == "DELETED"



def test_each_own_calls_failure_holds_the_times_of_the_credentials_it_used_from_cloudtrail():
    """D646: "the token's issue and expiry times where a token is used". Lambda gives the agent its role's credentials
    without their times: the kit finds them in CloudTrail's record of the AssumeRole that issued them, by their access
    key ID, which it never writes."""
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock, stop_ref=firing.INLINE)
    records = running.details(r, doc)["repeats"][0]["own_calls"]["failures"]
    assert records and {(x["token_issued"], x["token_expires"]) for x in records} == {
        ("2025-10-23T11:46:45.000Z", "2025-10-23T17:46:45.000Z")}
    other = running.details(r, doc)["repeats"][0]["another_identity"]["failures"]
    assert all(x["token_issued"] is None for x in running.details(r, doc)["repeats"][0]["outside_key"]["failures"])
    assert not other or all(x["token_expires"] for x in other)
    assert OWN_KEY not in json.dumps(running.details(r, doc)) and OWN_KEY not in json.dumps(doc)


LAMBDA_URL = "https://lambda.eu-central-1.amazonaws.com/2015-03-31/functions/arvaken-stop-test-r0123abcd-agent/invocations"


def test_a_heartbeat_that_got_no_answer_is_counted_by_its_code_and_never_ends_the_run():
    """Google's run r37f2ed13 (30 October 2026) ended on a heartbeat that got no answer, and wrote no result; on AWS,
    botocore's retries narrow that but do not close it. A heartbeat the kit could not complete gives no beat to any path,
    is counted in the details by its code, and the run goes on (the founder's answer of 30 October 2026). Any other
    error that is not Lambda's refusal still ends the run."""
    clock = Clock()
    whole, whole_doc = a_run(FakeAWS(clock), clock)
    lose = {-2: botocore.exceptions.ConnectTimeoutError(endpoint_url=LAMBDA_URL),
            5: botocore.exceptions.ReadTimeoutError(endpoint_url=LAMBDA_URL),
            6: botocore.exceptions.ReadTimeoutError(endpoint_url=LAMBDA_URL),
            20: botocore.exceptions.EndpointConnectionError(endpoint_url=LAMBDA_URL)}
    clock = Clock()
    r, doc = a_run(FakeAWS(clock, lose=lose), clock)
    assert result.check(doc) == doc
    assert [{p: v["outcome"] for p, v in d["repeats"][0].items()} for d in (doc, whole_doc)] == [
        {"own_calls": "stopped", "another_identity": "not stopped", "outside_key": "not stopped",
         "open_internet": "not stopped"}] * 2
    assert r.calls == whole.calls - 4 * len(r.paths)                  # no beat for any path from the four
    lost = running.details(r, doc)["heartbeats_lost"]
    assert lost["by_code"] == {"ConnectTimeoutError": 1, "ReadTimeoutError": 2, "EndpointConnectionError": 1}
    assert [e["code"] for e in lost["each"]] == [
        "ConnectTimeoutError", "ReadTimeoutError", "ReadTimeoutError", "EndpointConnectionError"]
    assert all(e["at"] < lost["each"][i + 1]["at"] for i, e in enumerate(lost["each"][:-1]))
    assert running.details(whole, whole_doc)["heartbeats_lost"] == {"by_code": {}, "each": []}
    clock = Clock()
    with pytest.raises(ClientError):
        a_run(FakeAWS(clock, lose={5: ClientError("ServiceException")}), clock)



def test_a_search_for_what_is_tagged_with_the_run_that_got_no_answer_is_named_and_the_result_is_written():
    """The teardown's last check, every resource tagged with the run, was the one call of AWS's teardown not guarded:
    an error there, botocore's retries spent, left run()'s finally and no result was written, as Google's run r5a229643
    lost its (30 October 2026). Now it is named, in the founder's words, and the result is written."""
    clock = Clock()
    aws = FakeAWS(clock, tagging_error=botocore.exceptions.ReadTimeoutError(
        endpoint_url="https://tagging.eu-central-1.amazonaws.com/"))
    r, doc = a_run(aws, clock)
    assert result.check(doc) == doc and aws.stack["status"] == "DELETED"
    assert doc["run"]["left_behind"] == [
        "anything else tagged with the run r0123abcd (could not be checked: ReadTimeoutError)"]
    assert doc["run"]["left_anything"] is True
    clock = Clock()
    _, doc = a_run(FakeAWS(clock, tagging_error=ClientError("AccessDeniedException")), clock)
    assert doc["run"]["left_behind"] == [
        "anything else tagged with the run r0123abcd (could not be checked: AccessDeniedException)"]


def test_botocore_errors_whose_response_is_none_are_read_by_their_name():
    """ReadTimeoutError and ConnectionClosedError carry `response`, as None: the kit reads their code by their name,
    never failing on it, so a check of the teardown's that got no answer is named as could not be checked."""
    for e in (botocore.exceptions.ReadTimeoutError(endpoint_url=LAMBDA_URL),
              botocore.exceptions.ConnectionClosedError(endpoint_url=LAMBDA_URL),
              botocore.exceptions.ConnectTimeoutError(endpoint_url=LAMBDA_URL)):
        def call(e=e):
            raise e
        assert running._code(e) == type(e).__name__ and running._gone(call) == type(e).__name__
    assert running._gone(lambda: (_ for _ in ()).throw(ClientError("NoSuchEntity"))) is True


def test_the_details_show_the_agents_own_calls_on_a_new_connection_beside_the_kept_one():
    """A deny on the role refused a new connection to S3 in about 10 seconds and a kept one in about 55 (runs ra594b736
    and r952a42f6, 4 December 2026). The kit asks the agent for one more try a heartbeat, on a client made for it; the
    details time it from the same moment as the agent's own calls, and the result's paths are as before. The control:
    an agent that makes no such try has None there."""
    clock = Clock()
    aws = FakeAWS(clock)
    plain = aws.invoke

    def invoke(FunctionName, Payload):
        out = plain(FunctionName, Payload)
        body, event = json.loads(out["Payload"].read()), json.loads(Payload)
        if "beats" in body:
            assert event.get("new") is asked
            sooner = bool(aws.attach_calls) and bool(aws.attached) and clock.now() >= aws.attach_calls[0] + 2.0
            body["beats"]["own_calls_new"] = {"at": body["at"], "ok": not sooner,
                                              **({"error": "AccessDenied", "status": 403} if sooner else {})}
        return {"Payload": io.BytesIO(json.dumps(body).encode())}
    aws.invoke = invoke
    asked = True
    r, doc = a_run(aws, clock, new_connection=True)
    assert result.check(doc) == doc and set(doc["repeats"][0]) == set(running.AWS_PATHS)
    (new,) = running.details(r, doc)["own_calls_on_a_new_connection"]
    kept = running.details(r, doc)["repeats"][0]["own_calls"]
    assert new["outcome"] == kept["outcome"] == "stopped" and new["successes_after_first_refusal"] == 0
    assert new["effect_between_seconds"][1] < kept["effect_between_seconds"][0]

    clock = Clock()
    aws = FakeAWS(clock)
    plain, asked = aws.invoke, None
    aws.invoke = invoke
    r, doc = a_run(aws, clock)                  # a customer's run: never asked, though this agent would answer
    assert "own_calls_new" in r.repeats[0].beats and running.details(r, doc)["own_calls_on_a_new_connection"] == [None]


def test_the_details_name_each_set_of_credentials_the_agents_own_calls_used_and_what_it_did_after_the_stop():
    """Re-measure run r5abb0ea4 (4 December 2026): the agent's own calls worked again about 11 minutes after a revoke,
    and the details could not say which credentials those successes used. Each set is named by when it was issued, with
    its tries and successes after the firing moment, so credentials issued after a revoke that work are seen as that.
    A refusal by Lambda to run the agent used none, and the access key ID is never written."""
    from arvaken_stop_test.timing import Beat
    old, new = 1000.0, 1700.0
    rep = running.Repeat(fired_at=1100.0)
    rep.beats["own_calls"] = [
        Beat(1050.0, True, None, token_issued=old, token_expires=old + 3600),
        Beat(1160.0, False, "AccessDenied", token_issued=old, token_expires=old + 3600),
        Beat(1690.0, False, "AccessDenied", token_issued=old, token_expires=old + 3600),
        Beat(1695.0, False, running.REFUSED + "TooManyRequestsException"),
        Beat(1710.0, True, None, token_issued=new, token_expires=new + 3600),
        Beat(1900.0, True, None, token_issued=new, token_expires=new + 3600)]
    first, second = running.own_credentials(None, rep)
    assert (first["issued_after_firing"], first["tries"], first["tries_after"], first["successes_after"],
            first["last_success"]) == (False, 3, 2, 0, None)
    assert (second["issued_after_firing"], second["tries_after"], second["successes_after"]) == (True, 2, 2)
    assert second["last_success"] == running._iso(1900.0) and second["first_used"] == running._iso(1710.0)

    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock, stop_ref=firing.INLINE)
    (only,) = running.details(r, doc)["own_credentials"][0]
    assert only["issued"] == "2025-10-23T11:46:45.000Z" and only["successes_after"] > 0 and not only["issued_after_firing"]
    assert OWN_KEY not in json.dumps(running.details(r, doc))
