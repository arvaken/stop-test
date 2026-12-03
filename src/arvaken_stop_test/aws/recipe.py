"""Build B: the fastest full stop (`stop-test aws recipe`). The kit tries the stops you name on its own test agent, each
alone and then in the combinations worth trying, ranks them by the time until every path a stop can reach is quiet,
and hands back the commands, in order, with the measured time and the runs behind it. You run the commands yourself:
the kit fires each stop only on its own test agent's roles, and takes it off at the end, as every run does.

Each trial is one whole run (run.run) on a fresh stack: revoking sessions leaves a role unable to recover inside a run,
so trials are never chained on one. Every path of a combination is timed from its first stop's firing (Run.also), so a
combined time errs slower, never faster.

The words marked CUSTOMER TEXT the founder approved as written at 12:07:50 UTC on 3 December 2026 (FOR-APPROVAL-3.md).
"""
from __future__ import annotations

import itertools
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from arvaken_stop_test.aws import fire as firing
from arvaken_stop_test.timing import PATH_WORDS

STOPPED = "stopped"
MOST_TRIED = 3                      # combinations measured, at most, after the singles
SEALED_RUNS = 3                     # runs of the best combination behind the recipe's time, as for every measurement

# What to do about a path no stop of the cloud reaches, by path
# CUSTOMER TEXT: approved as written by the founder ("Approve as written", 12:07:50 UTC on 3 December 2026; FOR-APPROVAL-3.md)
WHAT_TO_DO = {
    "outside_key": "Rotate or revoke the key at the outside service: no cloud stop reaches a key the agent holds for "
                   "another service.",
    "open_internet": "Block the agent's way out of your network (a security group, a network firewall or a NAT rule): "
                     "no identity stop reaches a call that needs no credentials.",
    "another_identity": "Revoke the second role's sessions too, or deny it: a stop on the agent's own role does not "
                        "reach a role it already became.",
}
# CUSTOMER TEXT: approved as written by the founder ("Approve as written", 12:07:50 UTC on 3 December 2026; FOR-APPROVAL-3.md)
RECIPE = ("These {k} commands, in this order, silenced every path a stop can reach in {s} seconds, in {ok} of {n} "
          "runs.")
RECIPE_ONE = "This command silenced every path a stop can reach in {s} seconds, in {ok} of {n} runs."
CURRENT_OPEN = "Your current runbook took {s} seconds and left {m} {paths} open."
CURRENT_ALL = "Your current runbook silenced every path a stop can reach in {s} seconds."
UNREACHED = "No stop we tried reached {path}. {what}"
NONE_SILENT = "No combination we tried silenced every path a stop can reach: {paths} kept working."
SLOWER = "Measured together they took {s} seconds, slower than their times alone predicted ({p} seconds)."


def silenced(found: dict[str, Any]) -> dict[str, float | None]:
    """Each path's time to silence in one run, from timing.judge's results: the latest moment of its effect, where it
    stopped (the slower end, so a time errs slower); None where it did not."""
    out: dict[str, float | None] = {}
    for p, f in found.items():
        if f.outcome == STOPPED and f.effect_between:
            out[p] = float(f.effect_between[1])
        elif f.outcome in (STOPPED, "stopped, then succeeded again", "not stopped"):
            out[p] = None
    return out                      # a path not run or not measured is left out: it says nothing either way


def reachable(singles: dict[str, dict[str, float | None]]) -> list[str]:
    """The paths at least one stop silenced alone, in the map's order."""
    seen = {p for times in singles.values() for p, t in times.items() if t is not None}
    order = [p for p in PATH_WORDS if p in seen]
    return order + sorted(seen - set(order))


def predict(singles: dict[str, dict[str, float | None]], combo: Sequence[str]) -> float | None:
    """A combination's predicted time to silence every reachable path: each path stops at the first of its stops to
    reach it, so the slowest path's fastest stop. None where a reachable path is reached by none of them."""
    worst = 0.0
    for p in reachable(singles):
        times = [singles[s].get(p) for s in combo]
        best = min((t for t in times if t is not None), default=None)
        if best is None:
            return None
        worst = max(worst, best)
    return worst


def ordered(singles: dict[str, dict[str, float | None]], combo: Sequence[str]) -> tuple[str, ...]:
    """A combination's stops in the order to fire them: the one that silences the slowest of its paths first, so that
    the path that takes longest starts soonest."""
    def slowest_it_is_first_for(s: str) -> float:
        mine = [t for p in reachable(singles) if (t := singles[s].get(p)) is not None and
                t == min((singles[o].get(p) for o in combo if singles[o].get(p) is not None), default=None)]
        return max(mine, default=-1.0)
    return tuple(sorted(combo, key=lambda s: (-slowest_it_is_first_for(s), list(singles).index(s))))


def worth_trying(singles: dict[str, dict[str, float | None]], most: int = MOST_TRIED) -> list[tuple[str, ...]]:
    """The combinations worth measuring, best predicted first, at most `most`: the smallest set of stops with the best
    predicted time, then any other set as small that predicts as well, then every stop together. A single stop is
    never among them: its run is already done."""
    stops = list(singles)
    if len(stops) < 2:
        return []
    best = predict(singles, stops)
    if best is None:
        return []
    found: list[tuple[str, ...]] = []
    for k in range(2, len(stops) + 1):
        for combo in itertools.combinations(stops, k):
            if predict(singles, combo) == best:
                found.append(ordered(singles, combo))
        if found:
            break
    everything = ordered(singles, stops)
    if everything not in found:
        found.append(everything)
    return found[:most]


def command(stop: str, role: str, second_role: str = "<the second role>") -> list[str]:
    """The AWS CLI lines that fire a stop on your agent's role, as you would run them: the kit never runs these on
    your agent."""
    if stop == firing.INLINE:
        return [f"aws iam put-role-policy --role-name {role} --policy-name {firing.INLINE} "
                f"--policy-document '{firing.INLINE_DOCUMENT}'"]
    if stop == firing.REVOKE:
        # the moment is now, filled in by the shell as the command runs, never a moment written in the recipe: an old
        # moment revokes nothing issued since (a POSIX shell's date; the README gives PowerShell's)
        doc = firing.revoke_document(0).replace('"', '\\"').replace("1970-01-01T00:00:00Z", NOW)
        return [f'aws iam put-role-policy --role-name {r} --policy-name {firing.REVOKE_POLICY} --policy-document "{doc}"'
                for r in (role, second_role)]
    return [f"aws iam attach-role-policy --role-name {role} --policy-arn {stop}"]


NOW = "$(date -u +%Y-%m-%dT%H:%M:%SZ)"


@dataclass
class Trial:
    stops: tuple[str, ...]
    run: str
    times: dict[str, float | None]
    silent_in: float | None             # every reachable path silent, by the slowest; None where one kept working
    reference: str = ""                 # the result's reference, the SHA-256 of its signature


@dataclass
class Recipe:
    singles: list[Trial] = field(default_factory=list)
    combined: list[Trial] = field(default_factory=list)
    sealed: list[Trial] = field(default_factory=list)       # the best's further runs, for its measured time
    current: Trial | None = None
    paths: list[str] = field(default_factory=list)          # reachable
    unreached: list[str] = field(default_factory=list)


def _silent_in(times: dict[str, float | None], paths: Sequence[str]) -> float | None:
    if any(times.get(p) is None for p in paths):
        return None
    return max((times[p] for p in paths), default=0.0)


def best(rec: Recipe) -> Trial | None:
    """The fastest trial that silenced every reachable path; a combination wins only where it is faster than every
    single, and a tie goes to fewer stops."""
    done = [t for t in rec.singles + rec.combined if t.silent_in is not None]
    return min(done, key=lambda t: (t.silent_in, len(t.stops)), default=None)


Trier = Callable[[tuple[str, ...]], tuple[str, dict[str, float | None], str]]


def find(stops: Sequence[str], trial: Trier, current: Sequence[str] = (), seal: int = SEALED_RUNS,
         say: Callable[[str], None] = lambda _: None) -> Recipe:
    """The whole search. `trial(stops)` runs one combination (one stop alone) on a fresh stack and returns its run's
    name, each path's time to silence (silenced) and its result's reference. The best is run again until it has
    `seal` runs in all; its slowest is its time. `current` is your runbook's stops, timed once as given."""
    rec = Recipe()
    singles: dict[str, dict[str, float | None]] = {}
    for s in stops:
        say(f"Trying {s} alone.")
        name, times, ref = trial((s,))
        singles[s] = times
        rec.singles.append(Trial((s,), name, times, None, ref))
    rec.paths = reachable(singles)
    every = {p for times in singles.values() for p in times}
    rec.unreached = [p for p in PATH_WORDS if p in every and p not in rec.paths]
    for t in rec.singles:
        t.silent_in = _silent_in(t.times, rec.paths)
    for combo in worth_trying(singles):
        say(f"Trying {', '.join(combo)} together.")
        name, times, ref = trial(combo)
        rec.combined.append(Trial(combo, name, times, _silent_in(times, rec.paths), ref))
    top = best(rec)
    if top is not None:
        for i in range(seal - 1):
            say(f"Running {', '.join(top.stops)} again ({i + 2} of {seal}).")
            name, times, ref = trial(top.stops)
            rec.sealed.append(Trial(top.stops, name, times, _silent_in(times, rec.paths), ref))
    if current:
        say(f"Timing your current runbook: {', '.join(current)}.")
        name, times, ref = trial(tuple(current))
        rec.current = Trial(tuple(current), name, times, _silent_in(times, rec.paths), ref)
    return rec


def _seconds(s: float) -> str:
    return f"{s:.0f}" if s >= 10 else f"{s:.1f}"


def summary(rec: Recipe, role: str = "<your agent's role>", second_role: str = "<the second role>") -> dict[str, Any]:
    """What the recipe says: its line, the commands in order, the runs behind it, your runbook's line, and each path no
    stop reached with what to do about it."""
    top = best(rec)
    out: dict[str, Any] = {"format": "stop-test-recipe/1", "paths": rec.paths, "unreached": [
        {"path": p, "said": UNREACHED.format(path=PATH_WORDS.get(p, p), what=WHAT_TO_DO.get(p, ""))}
        for p in rec.unreached],
        "trials": [{"stops": list(t.stops), "run": t.run, "silent_in_seconds": t.silent_in, "times": t.times,
                    "reference": t.reference} for t in rec.singles + rec.combined + rec.sealed
                   + ([rec.current] if rec.current is not None else [])]}
    if top is None:
        kept = sorted({p for t in rec.singles + rec.combined for p in rec.paths if t.times.get(p) is None})
        out["said"] = NONE_SILENT.format(paths=", ".join(PATH_WORDS.get(p, p) for p in kept))
        out["commands"] = []
    else:
        runs = [top] + [t for t in rec.sealed if t.stops == top.stops]
        ok = [t for t in runs if t.silent_in is not None]
        slowest = max(t.silent_in for t in ok)
        line = RECIPE_ONE if len(top.stops) == 1 else RECIPE
        out["said"] = line.format(k=len(top.stops), s=_seconds(slowest), ok=len(ok), n=len(runs))
        out["stops"] = list(top.stops)
        out["silent_in_seconds"] = slowest
        out["runs"] = [{"run": t.run, "reference": t.reference, "silent_in_seconds": t.silent_in} for t in runs]
        out["commands"] = [line for s in top.stops for line in command(s, role, second_role)]
        if len(top.stops) > 1:
            p = predict({t.stops[0]: t.times for t in rec.singles}, top.stops)
            if p is not None and slowest > p + 1.0:
                out["slower_than_predicted"] = SLOWER.format(s=_seconds(slowest), p=_seconds(p))
    if rec.current is not None:
        c = rec.current
        kept = [p for p in rec.paths if c.times.get(p) is None]
        if kept:
            reached = [c.times[p] for p in rec.paths if c.times.get(p) is not None]
            out["current"] = CURRENT_OPEN.format(s=_seconds(max(reached, default=0.0)), m=len(kept),
                                                 paths="path" if len(kept) == 1 else "paths")
        else:
            out["current"] = CURRENT_ALL.format(s=_seconds(c.silent_in or 0.0))
        out["current_run"] = {"stops": list(c.stops), "run": c.run, "reference": c.reference,
                              "open": kept, "silent_in_seconds": c.silent_in}
    return out


# CUSTOMER TEXT: approved as written by the founder ("Approve as written", 12:07:50 UTC on 3 December 2026; FOR-APPROVAL-3.md)
PAGE_TITLE = "Your fastest full stop"
TRIALS_HEADING = "Every try"
BEFORE_AFTER = "Before: {before}. After: {after}."


def page(said: dict[str, Any]) -> str:
    """The recipe's page: its line, the commands in order, your runbook before and the recipe after, each path no stop
    reached, and every try with its run's reference, so that each time can be checked against its own result."""
    import html
    e = html.escape
    out = [f"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{e(PAGE_TITLE)}</title>",
           "<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem}"
           "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:.4rem;text-align:left}"
           "pre{white-space:pre-wrap;background:#f4f4f4;padding:.6rem}</style></head><body>",
           f"<h1>{e(PAGE_TITLE)}</h1>", f"<p><strong>{e(said['said'])}</strong></p>"]
    if said.get("commands"):
        out.append("<pre>" + "\n".join(e(c) for c in said["commands"]) + "</pre>")
    if said.get("slower_than_predicted"):
        out.append(f"<p>{e(said['slower_than_predicted'])}</p>")
    if "current" in said:
        out.append(f"<p>{e(BEFORE_AFTER.format(before=said['current'].rstrip('.'), after=said['said'].rstrip('.')))}</p>")
    for u in said.get("unreached", []):
        out.append(f"<p>{e(u['said'])}</p>")
    out.append(f"<h2>{e(TRIALS_HEADING)}</h2><table><thead><tr><th>Stops, in order</th><th>Run</th>"
               "<th>Every path a stop can reach quiet in</th><th>Result's reference</th></tr></thead><tbody>")
    for t in said.get("trials", []):
        quiet = "not all" if t["silent_in_seconds"] is None else f"{_seconds(t['silent_in_seconds'])} s"
        out.append(f"<tr><td>{e(', '.join(t['stops']))}</td><td>{e(t['run'])}</td><td>{e(quiet)}</td>"
                   f"<td><code>{e(t['reference'] or '')}</code></td></tr>")
    out.append("</tbody></table></body></html>")
    return "\n".join(out) + "\n"


def dumps(summary_doc: dict[str, Any]) -> str:
    return json.dumps(summary_doc, indent=2, sort_keys=True)
