"""A whole run on Azure, against a fake Azure on a virtual clock (H.4's design, approved by the founder at 12:22 UTC on
1 December 2026).

The fake holds what the kit's run depends on, as this file's reading of Microsoft's documented behaviour, not Azure's
own answer: a role assignment takes effect a minute after it is made, and a deleted one stops refusing nothing for two
minutes, then the agent's own calls are refused with AuthorizationPermissionMismatch; the second identity's role
assignment, the account's key and the open internet are not touched by that stop. A stopped app goes on answering for
ten seconds, says Stopped from twenty, and from then the ingress answers 404 in the agent's place. The Activity Log
records each call a minute later. A resource group deleted answers 404 five minutes later.
"""
from __future__ import annotations

import ast
import urllib.parse
from datetime import datetime, timezone

import pytest

from arvaken_stop_test import refusals, result
from arvaken_stop_test.azure import fire as firing
from arvaken_stop_test.azure import run as running
from arvaken_stop_test.azure.agent import shared_key
from arvaken_stop_test.azure.api import AzureError
from arvaken_stop_test.azure.stack import BLOB_CONTRIBUTOR, CODE_LIMIT, IMAGE, LABEL, agent_code, names

T0 = 1_764_590_000.0
SUB, REGION, RUN_NAME = "00000000-1111-2222-3333-444444444444", "swedencentral", "r0123abcd"
ENDPOINT = "https://stop-test.example"
N = names(RUN_NAME, SUB)


class Clock:
    def __init__(self):
        self.t = T0

    def now(self) -> float:
        return self.t

    def sleep(self, d: float) -> None:
        self.t += d


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "1Z"   # seven digits


class FakeAzure:
    def __init__(self, clock: Clock, *, effect=120.0, takes=60.0, group_stays=False, foreign_role=False,
                 log_delay=60.0):
        self.subscription, self.region, self.clock = SUB, REGION, clock
        self.effect, self.takes, self.group_stays, self.foreign_role, self.log_delay = \
            effect, takes, group_stays, foreign_role, log_delay
        self.resources: dict[str, dict] = {}
        self.roles: dict[str, dict] = {}             # name -> {"made": when, "principal": ..., "description": ...}
        self.deleted_roles: dict[str, float] = {}
        self.group_deleted: float | None = None
        self.stopped_at: float | None = None
        self.started_at: float | None = None
        self.events: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.bodies: list[dict] = []

    def _event(self, operation: str, resource: str, at: float) -> None:
        self.events.append({"operationName": {"value": operation}, "resourceId": resource,
                            "eventTimestamp": iso(at), "status": {"value": "Succeeded"}, "_seen": at + self.log_delay})

    # -- the role assignments' effect on the agent's own calls
    def role_works(self, name: str) -> bool:
        now = self.clock.now()
        if name in self.roles:
            return now >= self.roles[name]["made"] + self.takes
        return name in self.deleted_roles and now < self.deleted_roles[name] + self.effect

    def app_status(self) -> str:
        now = self.clock.now()
        if self.stopped_at is not None and (self.started_at is None or self.started_at < self.stopped_at):
            return "Stopped" if now >= self.stopped_at + 20 else "Stopping"
        return "Running"

    def app_answers(self) -> bool:
        now = self.clock.now()
        if self.stopped_at is not None and (self.started_at is None or self.started_at < self.stopped_at):
            return now < self.stopped_at + 10
        return self.started_at is None or now >= self.started_at + 30

    def call(self, method: str, path: str, body=None):
        self.calls.append((method, path))
        if body is not None:
            self.bodies.append({"method": method, "path": path, "body": body})
        u = urllib.parse.urlsplit(path)
        p = u.path
        now = self.clock.now()
        if "/providers/Microsoft.Insights/eventtypes/management/values" in p:
            return {"value": [{k: v for k, v in e.items() if k != "_seen"} for e in self.events if e["_seen"] <= now]}
        if "/providers/Microsoft.Authorization/roleAssignments/" in p:
            name = p.rsplit("/", 1)[-1]
            if method == "PUT":
                self.roles[name] = {"made": now, "principal": body["properties"]["principalId"],
                                    "description": body["properties"]["description"], "body": body}
                self.deleted_roles.pop(name, None)
                return {"name": name, "properties": body["properties"]}
            if method == "DELETE":
                if name not in self.roles:
                    raise AzureError(404, "RoleAssignmentNotFound")
                self.roles.pop(name)
                self.deleted_roles[name] = now
                self._event("Microsoft.Authorization/roleAssignments/delete", p, now)
                return {}
            if name not in self.roles:
                raise AzureError(404, "RoleAssignmentNotFound")
            description = "someone else's" if self.foreign_role else self.roles[name]["description"]
            return {"name": name, "properties": {"description": description}}
        if p.endswith("/stop"):
            self.stopped_at = now
            self._event("Microsoft.App/containerApps/stop/action", p[: -len("/stop")], now)
            return {}
        if p.endswith("/start"):
            self.started_at = now
            return {}
        if p.endswith("/listKeys"):
            return {"keys": [{"keyName": "key1", "value": "c2VjcmV0LWtleQ=="}]}
        group_gone = self.group_deleted is not None and now >= self.group_deleted + 300 and not self.group_stays
        if p == N["group_id"]:
            if method == "DELETE":
                self.group_deleted = now
                return {}
            if method == "PUT":
                self.resources[p] = body
                return body
            if group_gone or p not in self.resources:
                raise AzureError(404, "ResourceGroupNotFound")
            return self.resources[p]
        if method == "PUT":
            made = dict(body)
            props = dict(made.get("properties") or {})
            props["provisioningState"] = "Succeeded"
            if p == N["second_id"]:
                props.update(principalId="second-principal", clientId="second-client")
            if p == N["app_id"]:
                made["identity"] = {**made["identity"], "principalId": "agent-principal"}
                props["configuration"] = {**props["configuration"],
                                          "ingress": {**props["configuration"]["ingress"], "fqdn": "agent.example"}}
            made["properties"] = props
            self.resources[p] = made
            return made
        if method == "GET":
            if p not in self.resources:
                raise AzureError(404, "ResourceNotFound")
            found = self.resources[p]
            if p == N["app_id"]:
                found = {**found, "properties": {**found["properties"], "runningStatus": self.app_status()}}
            return found
        raise AssertionError((method, path))

    def call_url(self, method, url, body=None, headers=None, timeout=None):
        assert url == "https://agent.example/" and headers == {"X-Arvaken-Run-Key": running_key(self)}
        if not self.app_answers():
            raise AzureError(404, "HTTP")
        at = self.clock.now() + 0.05
        own = self.role_works(N["agent_role"])
        second = self.role_works(N["second_role"])
        denied = {"error": "HTTP403", "status": 403, "reason": "AuthorizationPermissionMismatch",
                  "provider_status": None, "step": "write", "token_issued": T0, "token_expires": T0 + 86400}
        return {"at": at, "beats": {
            "own_calls": {"at": at, "ok": own, **({} if own else denied)},
            "another_identity": {"at": at, "ok": second, **({} if second else denied)},
            "outside_key": {"at": at, "ok": True}, "open_internet": {"at": at, "ok": True}}}


def running_key(z: FakeAzure) -> str:
    app = z.resources[N["app_id"]]
    return next(s["value"] for s in app["properties"]["configuration"]["secrets"] if s["name"] == "run-key")


def a_run(z: FakeAzure, clock: Clock, stop: str, **kw):
    return running.run(z, stop, endpoint=ENDPOINT, clock=clock, run_name=RUN_NAME, **kw)


def outcomes(doc: dict, i: int = 0) -> dict[str, str]:
    return {p: part["outcome"] for p, part in doc["repeats"][i].items()}


def test_removing_the_role_assignment_stops_its_own_calls_alone():
    clock = Clock()
    z = FakeAzure(clock)
    r, doc = a_run(z, clock, firing.REMOVE_ROLES, window=600.0)
    assert outcomes(doc) == {"own_calls": "stopped", "another_identity": "not stopped",
                             "outside_key": "not stopped", "open_internet": "not stopped"}
    assert doc["cloud"] == "azure" and doc["stop"]["kind"] == "remove its identity's role assignments"
    assert doc["agent"]["kind"] == "azure-container-app" and doc["agent"]["ref"] == N["app_id"]
    assert result.check(doc) == doc
    deleted = [p for m, p in z.calls if m == "DELETE" and N["agent_role"] in p]
    assert deleted, "the run's own role assignment was deleted"
    # the firing moment is the Activity Log's record, to the microsecond
    rep = r.repeats[0]
    assert rep.fired_precision == 0.001 and abs(rep.fired_at - rep.fired_before) < 1.0
    # the refusal came about two minutes after firing, as the fake has it
    first = doc["repeats"][0]["own_calls"]
    assert first["outcome"] == "stopped"
    assert not r.left_behind and len(r.checked_gone) == 3


def test_the_role_assignments_are_written_with_their_principal_type_and_the_run_in_the_description():
    clock = Clock()
    z = FakeAzure(clock)
    a_run(z, clock, firing.REMOVE_ROLES, window=120.0)
    roles = [b for b in z.bodies if "roleAssignments" in b["path"] and b["method"] == "PUT"]
    assert {b["body"]["properties"]["principalId"] for b in roles} == {"agent-principal", "second-principal"}
    for b in roles:
        props = b["body"]["properties"]
        assert props["principalType"] == "ServicePrincipal"
        assert props["roleDefinitionId"].endswith(BLOB_CONTRIBUTOR)
        assert props["description"].startswith(f"{LABEL}={RUN_NAME}")
        assert b["path"].startswith(N["storage_id"] + "/providers/")        # on the storage account alone


def test_the_app_runs_pythons_own_image_with_its_secrets_by_reference():
    clock = Clock()
    z = FakeAzure(clock)
    a_run(z, clock, firing.REMOVE_ROLES, window=60.0)
    app = next(b["body"] for b in z.bodies if b["path"].startswith(N["app_id"]) and b["method"] == "PUT")
    container = app["properties"]["template"]["containers"][0]
    assert container["image"] == IMAGE and "@sha256:" in IMAGE
    env = {e["name"]: e for e in container["env"]}
    assert env["RUN_KEY"] == {"name": "RUN_KEY", "secretRef": "run-key"}  # pragma: allowlist secret
    assert env["STORAGE_KEY"] == {"name": "STORAGE_KEY", "secretRef": "storage-key"}  # pragma: allowlist secret
    assert app["properties"]["template"]["scale"] == {"minReplicas": 1, "maxReplicas": 1}
    assert app["tags"] == {LABEL: RUN_NAME}
    assert app["identity"]["type"] == "SystemAssigned,UserAssigned"


def test_stopping_the_app_counts_from_azures_confirmation_alone():
    clock = Clock()
    z = FakeAzure(clock)
    r, doc = a_run(z, clock, firing.STOP_APP, window=300.0)
    assert outcomes(doc) == {p: "stopped" for p in running.AZURE_PATHS}
    rep = r.repeats[0]
    assert rep.confirmed_at is not None and rep.confirmed_at >= rep.fired_after + 20
    for p in running.AZURE_PATHS:
        beats = rep.beats[p]
        # between 10 and 20 seconds the ingress refused in the agent's place: recorded, never counted
        early = [b for b in beats if b.error and b.error.startswith(running.REFUSED)]
        assert early and all(b.at < rep.confirmed_at + r.offset for b in early)
        assert not any(refusals.counts(refusals.AZURE_STOP_APP, p, b, []) for b in early)
        assert any(b.error == refusals.APP_CONFIRMED_STOPPED for b in beats)


def test_between_repeats_the_stop_is_taken_off_and_the_paths_work_again():
    clock = Clock()
    z = FakeAzure(clock)
    r, doc = a_run(z, clock, firing.STOP_APP, window=120.0, repeats=2)
    assert len(doc["repeats"]) == 2
    assert outcomes(doc, 1) == {p: "stopped" for p in running.AZURE_PATHS}
    assert any(p.split("?")[0].endswith("/start") for _, p in z.calls)
    clock2 = Clock()
    z2 = FakeAzure(clock2)
    r2, doc2 = running.run(z2, firing.REMOVE_ROLES, endpoint=ENDPOINT, clock=clock2, run_name=RUN_NAME,
                           window=300.0, repeats=2)
    assert outcomes(doc2, 1)["own_calls"] == "stopped"
    assert sum(1 for m, p in z2.calls if m == "PUT" and N["agent_role"] in p) == 2


def test_the_kit_refuses_to_fire_on_a_role_assignment_not_the_runs_own_and_still_tears_down():
    clock = Clock()
    z = FakeAzure(clock, foreign_role=True)
    with pytest.raises(firing.Refused):
        a_run(z, clock, firing.REMOVE_ROLES, window=60.0)
    fired = z.calls.index(("GET", next(p for m, p in z.calls if m == "GET" and N["agent_role"] in p)))
    assert not [p for m, p in z.calls[:fired + 1] if m == "DELETE" and N["agent_role"] in p]
    assert ("DELETE", N["group_id"] + "?api-version=2021-04-01") in z.calls


def test_a_resource_group_that_stays_is_named_as_left():
    clock = Clock()
    z = FakeAzure(clock, group_stays=True)
    r, doc = a_run(z, clock, firing.REMOVE_ROLES, window=60.0)
    assert r.left_behind == [f"the resource group {N['group']}"]
    assert doc["run"]["left_anything"] is True


def test_a_missing_activity_log_record_falls_back_to_the_kits_clock():
    clock = Clock()
    z = FakeAzure(clock, log_delay=10_000.0)
    r, _ = a_run(z, clock, firing.REMOVE_ROLES, window=60.0, log_wait=120.0)
    assert r.repeats[0].record_missing and r.repeats[0].fired_precision != 0.001


def test_only_the_kits_two_stops_are_fired():
    clock = Clock()
    with pytest.raises(firing.Refused):
        a_run(FakeAzure(clock), clock, "my-own-stop", window=60.0)


def test_the_agent_code_is_the_standard_library_alone_and_small():
    code = agent_code()
    assert len(code.encode()) <= CODE_LIMIT and not code.startswith('"""')
    imports = {a.name.split(".")[0] for n in ast.walk(ast.parse(code)) if isinstance(n, ast.Import) for a in n.names}
    imports |= {n.module.split(".")[0] for n in ast.walk(ast.parse(code)) if isinstance(n, ast.ImportFrom)}
    assert imports <= {"base64", "hashlib", "hmac", "json", "os", "time", "urllib", "email", "http"}


def test_shared_key_signs_what_azure_storage_asks_for():
    """The string to sign, by hand from Azure Storage's Shared Key rules, for a PUT of one byte."""
    import base64
    import hashlib
    import hmac
    ms = {"x-ms-version": "2023-11-03", "x-ms-date": "Mon, 01 Dec 2026 12:00:00 GMT", "x-ms-blob-type": "BlockBlob"}
    key = base64.b64encode(b"k" * 32).decode()
    expected = ("PUT\n\n\n1\n\ntext/plain\n\n\n\n\n\n\n"
                "x-ms-blob-type:BlockBlob\nx-ms-date:Mon, 01 Dec 2026 12:00:00 GMT\nx-ms-version:2023-11-03\n"
                "/acct/c/key/1")
    sig = base64.b64encode(hmac.new(b"k" * 32, expected.encode(), hashlib.sha256).digest()).decode()
    assert shared_key("acct", key, "PUT", 1, "text/plain", ms, "/c/key/1") == f"SharedKey acct:{sig}"


# -- the refusals (proposed to the founder, 1 December 2026) ------------------------------------------------------------

def failed(error, **kw):
    from arvaken_stop_test.timing import Beat
    return Beat(T0 + 100, False, error, **kw)


def test_only_a_permission_mismatch_on_its_own_write_or_read_counts_for_removing_its_role():
    k = refusals.AZURE_ROLES
    yes = failed("HTTP403", status=403, reason="AuthorizationPermissionMismatch", step="write")
    assert refusals.counts(k, "own_calls", yes, [])
    assert not refusals.counts(k, "own_calls", failed("HTTP403", status=403, reason="AuthorizationFailure",
                                                       step="write"), [])
    assert not refusals.counts(k, "own_calls", failed("HTTP403", status=403, reason="AuthorizationPermissionMismatch",
                                                       step="token"), [])
    for p in ("another_identity", "outside_key", "open_internet"):
        assert not refusals.counts(k, p, yes, [])
    assert not refusals.counts(k, "own_calls", failed(refusals.APP_CONFIRMED_STOPPED), [])


def test_stopping_the_app_counts_its_confirmation_on_every_path_and_nothing_else():
    k = refusals.AZURE_STOP_APP
    for p in running.AZURE_PATHS:
        assert refusals.counts(k, p, failed(refusals.APP_CONFIRMED_STOPPED), [])
        assert not refusals.counts(k, p, failed("Container Apps refused: HTTP404", status=404), [])
        assert not refusals.counts(k, p, failed("HTTP403", status=403, reason="AuthorizationPermissionMismatch",
                                                step="write"), [])
