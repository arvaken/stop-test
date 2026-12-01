"""Firing the stop on Azure (H.4's design, approved by the founder at 12:22 UTC on 1 December 2026).

The two kinds of stop the design names for Azure, each fired on what the run made alone:

- **removing its identity's role assignments:** the run's role assignment for the app's own, system-assigned identity,
  deleted, and made again between repeats. The second identity's is left, as a stop on the first identity leaves it.
  Microsoft says a removed role assignment can take up to 10 minutes to take effect
  [source: azure-rbac-troubleshooting-10-minutes], hence Azure's window of 30 minutes (timing.WINDOWS).
- **stopping the app:** the Container App stopped [source: azure-container-apps-stop-api], and started again between
  repeats.

Both act only on what the run made: the role assignment is checked to be the run's by its name and its description,
and the app by its name and its tag, before anything is fired.
"""
from __future__ import annotations

import time
from collections.abc import Callable

from arvaken_stop_test.azure.api import Azure, AzureError
from arvaken_stop_test.azure.stack import APPS, LABEL, assign, names, role_description, role_url

# By the names the stop map gives them (arvaken/arvaken, apps/customer/src/azure-stops.ts), so a result reads as the
# declared stop it proves
ROLES_KIND, STOP_APP_KIND = "remove its role assignments", "stop the app"
REMOVE_ROLES, STOP_APP = "remove-role-assignments", "stop-app"
# The Activity Log's operation for each kind's call
OPERATIONS = {ROLES_KIND: "Microsoft.Authorization/roleAssignments/delete",
              STOP_APP_KIND: "Microsoft.App/containerApps/stop/action"}


class Refused(Exception):
    """The kit refuses to fire this stop. The message says why, in words for the person running it."""


def kind_of(stop_ref: str) -> str:
    return STOP_APP_KIND if stop_ref == STOP_APP else ROLES_KIND


def the_runs_own_role(z: Azure, run: str) -> str:
    url = role_url(run, z.subscription, "agent_role")
    found = z.call("GET", url)
    if (found.get("properties") or {}).get("description") != role_description(run):
        raise Refused(f"the role assignment {names(run, z.subscription)['agent_role']} is not this run's own")
    return url


def the_runs_own_app(z: Azure, run: str) -> str:
    app = names(run, z.subscription)["app_id"]
    found = z.call("GET", f"{app}?api-version={APPS}")
    if (found.get("tags") or {}).get(LABEL) != run:
        raise Refused(f"the app {names(run, z.subscription)['app']} is not this run's own: it is not tagged {LABEL}={run}")
    return app


def fire(z: Azure, run: str, stop_ref: str, now: Callable[[], float] = time.time) -> tuple[float, float]:
    """Fire the stop on what the run made. Returns the kit's clock just before the call and just after."""
    if stop_ref == STOP_APP:
        app = the_runs_own_app(z, run)
        before = now()
        z.call("POST", f"{app}/stop?api-version={APPS}", {})
        return before, now()
    url = the_runs_own_role(z, run)
    before = now()
    z.call("DELETE", url)
    return before, now()


def remove(z: Azure, run: str, stop_ref: str, agent_principal: str,
           sleep: Callable[[float], None] = time.sleep) -> None:
    """Take the stop the kit fired off again: the app started, or the role assignment made again by its own name."""
    if stop_ref == STOP_APP:
        z.call("POST", f"{names(run, z.subscription)['app_id']}/start?api-version={APPS}", {})
        return
    assign(z, run, "agent_role", agent_principal, sleep)


def running_status(z: Azure, run: str) -> str:
    """The app's running status, as Azure gives it [source: azure-container-apps-get-running-status]."""
    found = z.call("GET", f"{names(run, z.subscription)['app_id']}?api-version={APPS}")
    return str((found.get("properties") or {}).get("runningStatus") or "")


def is_gone(e: Exception) -> bool:
    return isinstance(e, AzureError) and e.status == 404
