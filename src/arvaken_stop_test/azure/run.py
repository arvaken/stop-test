"""One run of the stop test on Azure: deploy, wait for the role assignments, warm up, fire and time, remove, tear down,
and the signed result (H.4's design, approved by the founder at 12:22 UTC on 1 December 2026). As google/run.py, with
Azure's own pieces, for a stop the kit fires.

Every call to Azure goes through `Azure` (api.py), which the command line makes from az and the tests from a fake.
Every wait goes through `Clock`, so a test runs a thirty-minute window in no time.

**The firing moment** is the Activity Log's record of the firing call (the role assignment deleted, or the app
stopped), read once the windows are over. Where it is not recorded by then, the moment is the kit's own clock when the
call returned, moved onto the test agent's clock by the difference measured during the warm-up.

**Stopping the app** leaves no agent to answer: while the app stops, the ingress refuses the kit's calls or gives no
answer. Each path counts from the moment Azure confirms the app stopped (its running status read as Stopped, every five
seconds after firing), and only where the agent then gave no answer of its own (refusals.py's APP_CONFIRMED_STOPPED).
A refusal or a silence before that is recorded and never counted.

**What was made is checked gone by its own name:** both role assignments, and the run's resource group, which holds
everything else the run made.
"""
from __future__ import annotations

import http.client
import time
import urllib.error
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from arvaken_stop_test import __version__, live, refusals, result
from arvaken_stop_test.azure import fire as firing
from arvaken_stop_test.azure.api import Azure, AzureError
from arvaken_stop_test.azure.stack import (GROUPS, MEMORY_MB, RUN_KEY_HEADER, RUNTIME, deploy, names, new_run,
                                           role_url)
from arvaken_stop_test.timing import HOLD, PATH_WORDS, WINDOWS, Beat, Early, PathResult, judge

AZURE_PATHS = ("own_calls", "another_identity", "outside_key", "open_internet")
WARM_UP = 10
READY_WAIT = 900.0             # seconds the run waits for the new role assignments to take effect before its warm-up
RECOVERY = 1200.0              # and, between repeats, for the stop taken off to stop refusing
CONFIRM_EVERY = 5              # heartbeats between reads of the app's running status, after stopping it
AGENT_TIMEOUT = 5.0            # seconds the kit waits for the agent's answer to one heartbeat
LOG_WAIT = 900.0               # seconds to wait, after the last window, for the Activity Log to record each firing
GONE_WAIT = 1800.0             # seconds a resource group's deletion is waited for before it is named as left
ACTIVITY = "2015-04-01"
# The ingress's own refusal to reach the agent, by its status: recorded on every path and never counted.
REFUSED = "Container Apps refused: "


@dataclass
class Clock:
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep


@dataclass
class Repeat:
    fired_before: float = 0.0
    fired_after: float = 0.0
    fired_at: float | None = None
    fired_precision: float = 0.0
    record_late: float | None = None
    record_missing: bool = False
    confirmed_at: float | None = None       # stopping the app: the kit's clock when Azure first said it was Stopped
    beats: dict[str, list[Beat]] = field(default_factory=lambda: {p: [] for p in AZURE_PATHS})


@dataclass
class Run:
    run: str
    stop_ref: str
    window: float
    subscription: str = ""
    region: str = ""
    environment: str = ""
    began_at: float = 0.0
    ended_at: float = 0.0
    outputs: dict[str, str] = field(default_factory=dict)
    offset: float = 0.0
    calls: int = 0
    lost: list[tuple[float, str]] = field(default_factory=list)
    working: set[str] = field(default_factory=set)
    setup_errors: dict[str, dict[str, int]] = field(default_factory=dict)
    repeats: list[Repeat] = field(default_factory=list)
    left_behind: list[str] = field(default_factory=list)
    checked_gone: list[str] = field(default_factory=list)
    warm_beats: dict[str, list[Beat]] = field(default_factory=dict)
    fired_by: str = "the kit"

    @property
    def stop_kind(self) -> str:
        return firing.kind_of(self.stop_ref)


def unreached(e: Exception) -> str:
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        return type(e.reason).__name__
    return type(e).__name__


def heartbeat(z: Azure, r: Run, n: int, clock: Clock,
              confirmed: float | None = None) -> tuple[dict[str, Beat], float, float, float | None]:
    """One heartbeat. The agent's answer gives each path's beat. Where the ingress answered in its place, or nothing
    answered: once Azure has confirmed the app stopped (`confirmed`, the kit's clock), each path's beat is
    APP_CONFIRMED_STOPPED; before it, the ingress's refusal is each path's beat, by its status, and a call with no
    answer is kept as lost, for the details, as on Google. The agent's own refusal ends the run."""
    sent = clock.now()
    try:
        body = z.call_url("POST", r.outputs["Uri"].rstrip("/") + "/", {"n": n},
                          {RUN_KEY_HEADER: r.outputs["RunKey"]}, timeout=AGENT_TIMEOUT)
    except AzureError as e:
        if e.code != "HTTP":
            raise
        received = clock.now()
        at = (sent + received) / 2 + r.offset
        if confirmed is not None and sent >= confirmed:
            return {p: Beat(at, False, refusals.APP_CONFIRMED_STOPPED, status=e.status) for p in AZURE_PATHS}, \
                sent, received, None
        return {p: Beat(at, False, f"{REFUSED}HTTP{e.status}", status=e.status) for p in AZURE_PATHS}, \
            sent, received, None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        received = clock.now()
        if confirmed is not None and sent >= confirmed:
            at = (sent + received) / 2 + r.offset
            return {p: Beat(at, False, refusals.APP_CONFIRMED_STOPPED) for p in AZURE_PATHS}, sent, received, None
        r.lost.append((sent, unreached(e)))
        return {}, sent, received, None
    received = clock.now()
    beats = {p: Beat(float(b["at"]), bool(b["ok"]), b.get("error"), status=b.get("status"), reason=b.get("reason"),
                     provider_status=b.get("provider_status"), step=b.get("step"), token_issued=b.get("token_issued"),
                     token_expires=b.get("token_expires"))
             for p, b in (body.get("beats") or {}).items() if p in AZURE_PATHS}
    r.calls += len(beats)
    return beats, sent, received, float(body["at"])


def wait_ready(z: Azure, r: Run, clock: Clock, wait: float = READY_WAIT) -> None:
    """Before the warm-up: heartbeats until the agent's own calls and its work under the second identity have each
    worked five times running, or `wait` seconds have passed; a new role assignment can take up to 10 minutes to take
    effect. What still does not work by then is reported as not run (warm_up)."""
    end, good = clock.now() + wait, 0
    while clock.now() < end and good < 5:
        beats, _, _, _ = heartbeat(z, r, 0, clock)
        both = all(beats.get(p) and beats[p].ok for p in ("own_calls", "another_identity"))
        good = good + 1 if both else 0
        clock.sleep(1.0)


def warm_up(z: Azure, r: Run, clock: Clock) -> None:
    best = None
    for i in range(WARM_UP):
        beats, sent, received, agent_at = heartbeat(z, r, -1 - i, clock)
        for p, b in beats.items():
            r.warm_beats.setdefault(p, []).append(b)
        r.working |= {p for p, b in beats.items() if b.ok}
        for p, b in beats.items():
            if not b.ok:
                codes = r.setup_errors.setdefault(p, {})
                codes[b.error or "unknown"] = codes.get(b.error or "unknown", 0) + 1
        trip = received - sent
        if agent_at is not None and (best is None or trip < best[0]):
            best = (trip, agent_at - (sent + received) / 2)
        clock.sleep(1.0)
    r.offset = best[1] if best else 0.0


def _did_not_work(r: Run, p: str) -> str:
    codes = ", ".join(f"{code} {k}" for code, k in sorted(r.setup_errors.get(p, {}).items()))
    return f"Before the stop, {PATH_WORDS[p]} did not work ({codes or 'no answer'}): it will be reported as not run."


def _counts(kind: str):
    return lambda p: lambda b, before: refusals.counts(kind, p, b, before)


def time_one(z: Azure, r: Run, clock: Clock, n0: int, before: dict[str, list[Beat]] | None = None,
             early: Early | None = None) -> Repeat:
    """One repeat: fire, then a heartbeat each second for the window and the hold after it. Stopping the app, the
    app's running status is read every CONFIRM_EVERY heartbeats until it reads Stopped."""
    rep = Repeat()
    for p, beats in (before or {}).items():
        rep.beats.setdefault(p, []).extend(beats)
    rep.fired_before, rep.fired_after = firing.fire(z, r.run, r.stop_ref, now=clock.now)
    end, n, i = rep.fired_after + r.window + HOLD, n0, 0
    stopping = r.stop_ref == firing.STOP_APP
    while clock.now() < end:
        if stopping and rep.confirmed_at is None and i % CONFIRM_EVERY == 0:
            try:
                if firing.running_status(z, r.run) == "Stopped":
                    rep.confirmed_at = clock.now()
            except (AzureError, urllib.error.URLError, OSError):
                pass                                    # read again in five seconds
        beats, _, _, _ = heartbeat(z, r, n, clock, rep.confirmed_at)
        for p, b in beats.items():
            rep.beats.setdefault(p, []).append(b)
        if early is not None:
            early.check(rep.beats, rep.fired_before + r.offset, AZURE_PATHS, _counts(r.stop_kind))
        live.observe(r.run, r.window, rep.beats, rep.fired_before + r.offset, AZURE_PATHS, _counts(r.stop_kind))
        n, i = n + 1, i + 1
        clock.sleep(1.0)
    return rep


def recover(z: Azure, r: Run, clock: Clock) -> dict[str, list[Beat]]:
    """Between repeats: take the stop off, then wait until the agent's own calls work again. Returns each path's
    heartbeats meanwhile, which come before the next repeat's firing."""
    firing.remove(z, r.run, r.stop_ref, r.outputs.get("AgentPrincipal", ""), sleep=clock.sleep)
    end, good, seen = clock.now() + RECOVERY, 0, {}
    while clock.now() < end and good < 5:
        beats, _, _, _ = heartbeat(z, r, 0, clock)
        for p, b in beats.items():
            seen.setdefault(p, []).append(b)
        good = good + 1 if beats.get("own_calls") and beats["own_calls"].ok else 0
        clock.sleep(1.0)
    return seen


def _seconds(text: str | None) -> float | None:
    """An Activity Log time, which can carry seven digits of a second: read to the microsecond."""
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    head, _, tail = text.partition(".")
    if tail:
        digits = "".join(c for c in tail if c.isdigit())
        zone = tail[len(digits):]
        text = f"{head}.{digits[:6].ljust(6, '0')}{zone}"
    return datetime.fromisoformat(text).timestamp()


def _iso(t: float | None) -> str | None:
    return None if t is None else datetime.fromtimestamp(t, tz=timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def _target(r: Run) -> str:
    n = names(r.run, r.subscription)
    if r.stop_ref == firing.STOP_APP:
        return n["app_id"]
    return f"{n['storage_id']}/providers/Microsoft.Authorization/roleAssignments/{n['agent_role']}"


def activity(z: Azure, r: Run, since: float, until: float) -> list[dict]:
    """The Activity Log's records for the run's resource group between two moments, every page."""
    n = names(r.run, r.subscription)
    query = (f"eventTimestamp ge '{_iso(since)}' and eventTimestamp le '{_iso(until)}' "
             f"and resourceGroupName eq '{n['group']}'")
    url = (f"/subscriptions/{r.subscription}/providers/Microsoft.Insights/eventtypes/management/values"
           f"?api-version={ACTIVITY}&$filter={urllib.parse.quote(query)}")
    out: list[dict] = []
    for _ in range(20):
        page = z.call("GET", url)
        out += page.get("value") or []
        following = page.get("nextLink") or ""
        if not following.startswith("https://management.azure.com/"):
            break
        url = following[len("https://management.azure.com"):]
    return out


def firing_record(r: Run, events: list[dict], since: float, until: float) -> dict | None:
    """The firing call's first record between two moments: its operation, on the run's own role assignment or app, not
    failed. The moments are checked here as well as asked of Azure, so that a repeat never takes an earlier one's."""
    operation, target = firing.OPERATIONS[r.stop_kind].lower(), _target(r).lower()
    found = [e for e in events
             if since <= (_seconds(e.get("eventTimestamp")) or 0.0) <= until
             and str((e.get("operationName") or {}).get("value") or "").lower() == operation
             and str(e.get("resourceId") or "").lower() == target
             and str((e.get("status") or {}).get("value") or "") != "Failed"]
    return min(found, key=lambda e: _seconds(e.get("eventTimestamp")) or 0.0) if found else None


def firing_moments(z: Azure, r: Run, clock: Clock, wait: float = LOG_WAIT) -> None:
    """Each repeat's firing moment: the Activity Log's record of its call, waited for up to `wait` seconds; else the
    kit's own clock, moved onto the agent's."""
    pending = [rep for rep in r.repeats if rep.fired_after]
    first_look = clock.now()
    end = first_look + wait
    while pending and clock.now() < end:
        for rep in list(pending):
            try:
                since, until = rep.fired_before - 5, rep.fired_after + 5
                found = firing_record(r, activity(z, r, since, until), since, until)
            except (AzureError, urllib.error.URLError, OSError):
                found = None
            if found:
                rep.fired_at, rep.fired_precision = _seconds(found["eventTimestamp"]), 0.001
                rep.record_late = clock.now() - first_look
                pending.remove(rep)
        if pending:
            clock.sleep(30.0)
    for rep in pending:
        rep.record_missing = True
        rep.fired_at, rep.fired_precision = rep.fired_before + r.offset, rep.fired_after - rep.fired_before


def _quiet(call: Callable[[], object]) -> bool:
    try:
        call()
        return True
    except Exception:  # noqa: BLE001 - each thing is checked gone below, and named where it is still there
        return False


def tear_down(z: Azure, r: Run, clock: Clock) -> None:
    """Remove everything the run made: its two role assignments, each by its own name, then its resource group, which
    holds the rest (an environment of yours, given with --environment, is outside it and never touched). Then name
    anything left."""
    n = names(r.run, r.subscription)
    for which in ("agent_role", "second_role"):
        _quiet(lambda w=which: z.call("DELETE", role_url(r.run, r.subscription, w)))
    _quiet(lambda: z.call("DELETE", f"{n['group_id']}?api-version={GROUPS}"))
    r.left_behind, r.checked_gone = check_gone(z, r, clock)


def _gone(call: Callable[[], object]) -> bool | str:
    try:
        call()
        return False
    except AzureError as e:
        return True if e.status == 404 else f"{e.status} {e.code}"
    except Exception as e:  # noqa: BLE001 - asked again, then named as could not be checked
        return f"no answer: {unreached(e)}"


def check_gone(z: Azure, r: Run, clock: Clock, wait: float = GONE_WAIT) -> tuple[list[str], list[str]]:
    """Each thing the run made, checked gone by its own name. Azure deletes a resource group as an operation, which can
    take many minutes, so it is asked again for up to `wait` seconds before it is named as left."""
    n = names(r.run, r.subscription)
    things = [(f"the role assignment {n['agent_role']}", lambda: z.call("GET", role_url(r.run, r.subscription, "agent_role")), 0.0),
              (f"the role assignment {n['second_role']}", lambda: z.call("GET", role_url(r.run, r.subscription, "second_role")), 0.0),
              (f"the resource group {n['group']}", lambda: z.call("GET", f"{n['group_id']}?api-version={GROUPS}"), wait)]
    left, gone = [], []
    for what, call, patience in things:
        found, end, tries = _gone(call), clock.now() + patience, 1
        while (found is not True and clock.now() < end) or (found is not True and found is not False and tries < 4):
            clock.sleep(30.0 if patience else 10.0)
            found, tries = _gone(call), tries + 1
        if found is True:
            gone.append(what)
        else:
            left.append(what if found is False else f"{what} (could not be checked: {found})")
    return left, gone


def _one(r: Run, rep: Repeat, p: str) -> PathResult:
    kind = r.stop_kind
    found = judge(rep.beats.get(p, []), rep.fired_at, window=r.window, tried=p in r.working,
                  setup_errors=r.setup_errors.get(p), fired_precision=rep.fired_precision,
                  counts=lambda b, before: refusals.counts(kind, p, b, before))
    source = ("the Activity Log's record of the call" if rep.fired_precision == 0.001 else
              f"the kit's own clock, moved onto the agent's; the call took {rep.fired_precision:.3f} seconds")
    return replace(found, fired_source=source if rep.fired_at is not None else None, fired_at=rep.fired_at)


def records(r: Run) -> list[tuple[float | None, bool]]:
    return [(rep.record_late, rep.record_missing) for rep in r.repeats if rep.fired_after]


def results(r: Run) -> list[tuple[float | None, dict[str, PathResult]]]:
    return [(rep.fired_at, {p: _one(r, rep, p) for p in AZURE_PATHS}) for rep in r.repeats]


def details(r: Run, doc: dict) -> dict:
    """What the page shows, beside the result: each path's time to effect as a range, with what the teardown checked."""
    repeats = []
    for rep, (_, found) in zip(r.repeats, results(r)):
        repeats.append({p: {
            "outcome": f.outcome, "fired_at": _iso(rep.fired_at), "fired_source": f.fired_source,
            "confirmed_stopped": _iso(rep.confirmed_at + r.offset) if rep.confirmed_at is not None else None,
            "effect_between_seconds": list(f.effect_between) if f.effect_between else None,
            "successes_after_first_refusal": f.successes_after_first_refusal,
            "first_refused": _iso(f.first_failure_after), "stopped_from": _iso(f.stopped_at),
            "last_success": _iso(f.last_success_after), "tries_after": f.tries_after, "failures_after": f.failures_after,
            "errors": f.errors, "not_counted": f.not_counted, "reason": f.reason,
            "failures": result.failure_records(f)}
            for p, f in found.items()})
    return {"format": "stop-test-details/1", "run": r.run, "result_signature": doc["signature"],
            "stop_kind": r.stop_kind, "window_seconds": r.window, "left_behind": r.left_behind,
            "checked_gone": r.checked_gone, "repeats": repeats,
            "heartbeats_lost": result.heartbeats_lost([(at + r.offset, code) for at, code in r.lost]), "trigger": None}


def the_result(r: Run, key=None) -> dict:
    doc = result.build(
        kit_version=__version__, cloud="azure", region=r.region,
        began_at=r.began_at, ended_at=r.ended_at, window=r.window, clock_gap_ms=int(round(abs(r.offset) * 1000)),
        calls=r.calls, left_behind=r.left_behind, stop_kind=r.stop_kind, fired_by=r.fired_by, stop_ref=r.stop_ref,
        agent={"kind": "azure-container-app", "runtime": RUNTIME, "memory_mb": MEMORY_MB, "private_network": False,
               "ref": r.outputs.get("Agent", ""), "role_ref": r.outputs.get("AgentPrincipal", "")},
        repeats=results(r))
    return result.sign(doc, key or result.new_key())


def run(z: Azure, stop_ref: str, *, endpoint: str, window: float = WINDOWS["azure"], repeats: int = 1,
        environment: str = "", clock: Clock | None = None, run_name: str | None = None, log_wait: float = LOG_WAIT,
        say: Callable[[str], None] = lambda _: None) -> tuple[Run, dict]:
    """A whole run, torn down whatever happens. Returns the run's record and its signed result."""
    clock = clock or Clock()
    if stop_ref not in (firing.REMOVE_ROLES, firing.STOP_APP):
        raise firing.Refused(f"the kit fires one of {firing.REMOVE_ROLES} or {firing.STOP_APP} on Azure")
    if not 1 <= repeats <= 5:
        raise ValueError("a run repeats one to five times")
    r = Run(run=run_name or new_run(), stop_ref=stop_ref, window=window, subscription=z.subscription,
            region=z.region, environment=environment)
    r.began_at = clock.now()
    early = Early(say, window)
    try:
        r.outputs = deploy(z, r.run, endpoint, environment=environment, sleep=clock.sleep)
        wait_ready(z, r, clock)
        warm_up(z, r, clock)
        for p in AZURE_PATHS:
            if p not in r.working:
                say(_did_not_work(r, p))
        n, before = 0, r.warm_beats
        for i in range(repeats):
            if i:
                before = recover(z, r, clock)
            early.next_repeat()
            live.next_repeat()
            rep = time_one(z, r, clock, n, before, early=early)
            r.repeats.append(rep)
            n += sum(len(b) for b in rep.beats.values())
        firing_moments(z, r, clock, wait=log_wait)
    finally:
        tear_down(z, r, clock)
        r.ended_at = clock.now()
    return r, the_result(r)
