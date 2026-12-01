"""What the kit makes for a run on Azure (H.4's design, approved by the founder at 12:22 UTC on 1 December 2026), each
thing named with the run, in a resource group of the run's own, tagged `arvaken-stop-test=<run>` where Azure lets it be
tagged:

- the test agent: a Container App running agent.py in Python's own image, pinned by its digest, with one replica kept
  warm through the run. Its system-assigned identity is the identity the stop acts on;
- what it acts on: a storage account of the kit's own (no public blob access, shared-key access on, for path 3 alone)
  and a blob container in it, and a second, user-assigned identity of the run's, attached to the app too;
- the role assignments between them, and nothing else: each identity may write and read the account's blobs (Storage
  Blob Data Contributor), on that storage account alone, never on the resource group or the subscription.

Role assignments carry no tags: each is named by a GUID made from the run, and carries `arvaken-stop-test=<run>` in its
description, and the kit checks both before it deletes one. A Container Apps environment is made for the run where you
give none (`--environment`): some subscriptions are allowed one alone, and then you give yours, which is never changed.

A new role assignment can take up to 10 minutes to take effect [source: azure-rbac-troubleshooting-10-minutes], so the
run waits for the agent's own calls to work before its warm-up (run.py). A role assignment for an identity just made
is written with its principal type, as Microsoft's guide on assigning roles with templates asks, so that a replication
delay does not refuse it [source: azure-rbac-template-replication-delay, azure-rbac-template-set-principaltype].
"""
from __future__ import annotations

import ast
import secrets
import time
import uuid
from collections.abc import Callable
from importlib import resources
from typing import Any

from arvaken_stop_test.azure.api import Azure, AzureError

PREFIX = "arvaken-stop-test"
LABEL = "arvaken-stop-test"
IMAGE = "docker.io/library/python:3.12-slim-bookworm@sha256:57d96f71de145a98e7ceca18ee4ade77bba4103a33a72dfaea026b23625c6bf0"
BOOT = "import os; exec(compile(os.environ['AGENT_CODE'], 'agent.py', 'exec'))"
RUNTIME, MEMORY_MB, CPU = "python3.12", 1024, 0.5
PORT = 8080
CODE_LIMIT = 32 * 1024
# Each Resource Manager API's version, as the kit was written against it
GROUPS, IDENTITIES = "2021-04-01", "2023-01-31"
STORAGE, APPS, ROLES = "2023-05-01", "2024-03-01", "2022-04-01"
# Storage Blob Data Contributor, a built-in role: its ID is the same in every tenant
BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"
CONTAINER = "arvaken-stop-test"
RUN_KEY_HEADER = "X-Arvaken-Run-Key"
NAMESPACE = uuid.UUID("5d9a3e1c-6f0b-4c1e-9a54-0b6f8f2d7a11")     # the kit's own, for its role assignments' names


def new_run() -> str:
    """A run's name: r and eight hex digits, lower case, as Azure's names allow."""
    return "r" + secrets.token_hex(4)


def names(run: str, subscription: str) -> dict[str, str]:
    group = f"{PREFIX}-{run}"
    base = f"/subscriptions/{subscription}/resourceGroups/{group}/providers"
    short = f"arvaken-st-{run}"
    storage = f"arvst{run}"
    return {
        "group": group, "group_id": f"/subscriptions/{subscription}/resourceGroups/{group}",
        "app": short, "app_id": f"{base}/Microsoft.App/containerApps/{short}",
        "environment": short, "environment_id": f"{base}/Microsoft.App/managedEnvironments/{short}",
        "second": f"{short}-b", "second_id": f"{base}/Microsoft.ManagedIdentity/userAssignedIdentities/{short}-b",
        "storage": storage, "storage_id": f"{base}/Microsoft.Storage/storageAccounts/{storage}",
        # the role assignments' names: the agent's own identity's, and the second identity's
        "agent_role": str(uuid.uuid5(NAMESPACE, f"{run}/agent")),
        "second_role": str(uuid.uuid5(NAMESPACE, f"{run}/second")),
    }


def role_url(run: str, subscription: str, which: str) -> str:
    n = names(run, subscription)
    return f"{n['storage_id']}/providers/Microsoft.Authorization/roleAssignments/{n[which]}?api-version={ROLES}"


def role_description(run: str) -> str:
    return f"{LABEL}={run}. Removed when the run ends."


def agent_code() -> str:
    """agent.py as the app runs it: without its module docstring, which is for readers of this repository."""
    source = resources.files("arvaken_stop_test.azure").joinpath("agent.py").read_text(encoding="utf-8")
    first = ast.parse(source).body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        source = "\n".join(source.splitlines()[first.end_lineno:]).lstrip("\n")
    if len(source.encode()) > CODE_LIMIT:
        raise ValueError(f"the test agent's code is {len(source.encode())} bytes; the kit keeps it under {CODE_LIMIT}")
    return source


def _wait_done(z: Azure, path: str, sleep: Callable[[float], None], wait: float, what: str) -> dict:
    """A resource Azure makes as an operation: asked for until its provisioning state is Succeeded."""
    end = time.monotonic() + wait
    while True:
        found = z.call("GET", path)
        state = (found.get("properties") or {}).get("provisioningState")
        if state == "Succeeded":
            return found
        if state in ("Failed", "Canceled"):
            raise RuntimeError(f"{what} was not made: its provisioning state is {state}")
        if time.monotonic() >= end:
            raise TimeoutError(f"{what} was not ready in {int(wait)} seconds")
        sleep(5.0)


def _retry(call: Callable[[], Any], sleep: Callable[[float], None], tries: int = 12, wait: float = 10.0) -> Any:
    """A call naming an identity just made, which Entra ID may not yet show everywhere: tried again on 400 and 404 (a
    principal not found) for about two minutes."""
    for i in range(tries):
        try:
            return call()
        except AzureError as e:
            if e.status not in (400, 404) or i == tries - 1:
                raise
            sleep(wait)


def assign(z: Azure, run: str, which: str, principal: str, sleep: Callable[[float], None] = time.sleep) -> None:
    """One of the run's two role assignments, made (or made again, between repeats, by the same name)."""
    body = {"properties": {
        "roleDefinitionId": f"/subscriptions/{z.subscription}/providers/Microsoft.Authorization/roleDefinitions/{BLOB_CONTRIBUTOR}",
        "principalId": principal, "principalType": "ServicePrincipal", "description": role_description(run)}}
    try:
        _retry(lambda: z.call("PUT", role_url(run, z.subscription, which), body), sleep)
    except AzureError as e:
        if e.code != "RoleAssignmentExists":
            raise


def app_body(z: Azure, run: str, endpoint: str, environment_id: str, profiles: bool, run_key: str,
             storage_key: str, second_client: str) -> dict[str, Any]:
    n = names(run, z.subscription)
    env = [{"name": "AGENT_CODE", "value": agent_code()},
           {"name": "STORAGE_ACCOUNT", "value": n["storage"]}, {"name": "CONTAINER", "value": CONTAINER},
           {"name": "SECOND_CLIENT_ID", "value": second_client}, {"name": "ENDPOINT", "value": endpoint},
           {"name": "RUN_KEY", "secretRef": "run-key"}, {"name": "STORAGE_KEY", "secretRef": "storage-key"}]  # pragma: allowlist secret (names, not values)
    properties: dict[str, Any] = {
        "environmentId": environment_id,
        "configuration": {"activeRevisionsMode": "Single",
                          "ingress": {"external": True, "targetPort": PORT, "transport": "auto", "allowInsecure": False},
                          "secrets": [{"name": "run-key", "value": run_key},
                                      {"name": "storage-key", "value": storage_key}]},
        "template": {"containers": [{"name": "agent", "image": IMAGE, "command": ["python", "-c", BOOT], "env": env,
                                     "resources": {"cpu": CPU, "memory": f"{MEMORY_MB // 1024}Gi"}}],
                     "scale": {"minReplicas": 1, "maxReplicas": 1}}}
    if profiles:
        properties["workloadProfileName"] = "Consumption"
    return {"location": z.region, "tags": {LABEL: run},
            "identity": {"type": "SystemAssigned,UserAssigned", "userAssignedIdentities": {n["second_id"]: {}}},
            "properties": properties}


def deploy(z: Azure, run: str, endpoint: str, *, environment: str = "", sleep: Callable[[float], None] = time.sleep,
           wait: float = 900.0) -> dict[str, str]:
    """Make the run's things, in order; returns their names, the agent's identity, its address and the run's key."""
    n = names(run, z.subscription)
    tags = {LABEL: run}
    z.call("PUT", f"{n['group_id']}?api-version={GROUPS}", {"location": z.region, "tags": tags})
    second = z.call("PUT", f"{n['second_id']}?api-version={IDENTITIES}", {"location": z.region, "tags": tags})
    z.call("PUT", f"{n['storage_id']}?api-version={STORAGE}", {
        "location": z.region, "tags": tags, "sku": {"name": "Standard_LRS"}, "kind": "StorageV2",
        "properties": {"allowBlobPublicAccess": False, "allowSharedKeyAccess": True, "minimumTlsVersion": "TLS1_2",
                       "supportsHttpsTrafficOnly": True}})
    _wait_done(z, f"{n['storage_id']}?api-version={STORAGE}", sleep, wait, "the storage account")
    z.call("PUT", f"{n['storage_id']}/blobServices/default/containers/{CONTAINER}?api-version={STORAGE}",
           {"properties": {"publicAccess": "None"}})
    keys = z.call("POST", f"{n['storage_id']}/listKeys?api-version={STORAGE}", {}).get("keys") or []
    if not keys or not keys[0].get("value"):
        raise RuntimeError("Azure gave back no key for the run's storage account")
    second_props = second.get("properties") or {}
    assign(z, run, "second_role", second_props["principalId"], sleep)
    if environment:
        found = z.call("GET", f"{environment}?api-version={APPS}")
        profiles = bool((found.get("properties") or {}).get("workloadProfiles"))
        environment_id = environment
    else:
        z.call("PUT", f"{n['environment_id']}?api-version={APPS}", {
            "location": z.region, "tags": tags,
            "properties": {"workloadProfiles": [{"name": "Consumption", "workloadProfileType": "Consumption"}]}})
        _wait_done(z, f"{n['environment_id']}?api-version={APPS}", sleep, wait, "the Container Apps environment")
        profiles, environment_id = True, n["environment_id"]
    run_key = secrets.token_hex(16)
    z.call("PUT", f"{n['app_id']}?api-version={APPS}",
           app_body(z, run, endpoint, environment_id, profiles, run_key, keys[0]["value"], second_props["clientId"]))
    app = _wait_done(z, f"{n['app_id']}?api-version={APPS}", sleep, wait, "the test agent's app")
    principal = (app.get("identity") or {}).get("principalId") or ""
    fqdn = (((app.get("properties") or {}).get("configuration") or {}).get("ingress") or {}).get("fqdn") or ""
    if not principal or not fqdn:
        raise RuntimeError("the test agent's app has no identity or no address")
    assign(z, run, "agent_role", principal, sleep)
    return {"Agent": n["app_id"], "AgentPrincipal": principal, "SecondPrincipal": second_props["principalId"],
            "Storage": n["storage"], "Uri": f"https://{fqdn}", "RunKey": run_key,
            "Environment": environment_id, "Group": n["group_id"]}
