"""Build B's search for the fastest full stop (aws/recipe.py): which combinations it tries, in which order, how it
ranks them, and what it hands back."""
from __future__ import annotations

import json
from types import SimpleNamespace

from arvaken_stop_test.aws import fire as firing
from arvaken_stop_test.aws import recipe

DENY = "arn:aws:iam::111122223333:policy/agent-stop"
# Times alone, as the runs of 2 December found them in kind: a deny on the role stops the agent's own calls fast and
# not its second role's; revoking sessions stops both, the second role's slower; nothing reaches the outside key or the
# open internet
ALONE = {
    DENY: {"own_calls": 6.0, "another_identity": None, "outside_key": None, "open_internet": None},
    firing.REVOKE: {"own_calls": 20.0, "another_identity": 30.0, "outside_key": None, "open_internet": None},
    firing.INLINE: {"own_calls": 8.0, "another_identity": None, "outside_key": None, "open_internet": None},
}


def test_a_paths_time_is_the_slower_end_of_its_effect_and_a_path_that_kept_working_has_none():
    found = {"own_calls": SimpleNamespace(outcome="stopped", effect_between=(4.0, 6.0)),
             "another_identity": SimpleNamespace(outcome="not stopped", effect_between=None),
             "outside_key": SimpleNamespace(outcome="not run", effect_between=None)}
    assert recipe.silenced(found) == {"own_calls": 6.0, "another_identity": None}


def test_the_reachable_paths_are_those_some_stop_silenced_and_the_rest_are_named_unreached():
    assert recipe.reachable(ALONE) == ["own_calls", "another_identity"]


def test_a_combination_is_predicted_by_its_slowest_paths_fastest_stop():
    assert recipe.predict(ALONE, (DENY, firing.REVOKE)) == 30.0
    assert recipe.predict(ALONE, (DENY,)) is None                    # its second role is never reached
    assert recipe.predict(ALONE, (firing.REVOKE,)) == 30.0


def test_the_combinations_worth_trying_are_the_smallest_with_the_best_prediction_then_all_together():
    tried = recipe.worth_trying(ALONE)
    assert tried[0] == (firing.REVOKE, DENY)        # revoking first: it silences the slowest path, the second role
    assert (firing.REVOKE, firing.INLINE) in tried
    assert len(tried) <= recipe.MOST_TRIED
    assert recipe.worth_trying({DENY: ALONE[DENY]}) == []


def _trier(measured):
    runs = []

    def trial(stops):
        runs.append(stops)
        return f"r{len(runs):08x}", measured(stops), f"ref{len(runs)}"
    return trial, runs


def test_the_search_runs_each_alone_then_the_combinations_then_the_best_again_and_your_runbook():
    def measured(stops):
        times = {p: min((ALONE[s][p] for s in stops if ALONE[s][p] is not None), default=None) for p in ALONE[DENY]}
        return times
    trial, runs = _trier(measured)
    rec = recipe.find([DENY, firing.REVOKE, firing.INLINE], trial, current=(firing.INLINE,))
    assert runs[:3] == [(DENY,), (firing.REVOKE,), (firing.INLINE,)]
    assert rec.unreached == ["outside_key", "open_internet"]
    top = recipe.best(rec)
    # revoke alone ties the combination at 30 seconds: the tie goes to fewer stops
    assert top.stops == (firing.REVOKE,) and top.silent_in == 30.0
    assert [t.stops for t in rec.sealed] == [(firing.REVOKE,)] * (recipe.SEALED_RUNS - 1)
    assert runs[-1] == (firing.INLINE,)
    said = recipe.summary(rec, role="agent-role", second_role="second-role")
    assert said["said"] == recipe.RECIPE_ONE.format(s="30", ok=3, n=3)
    assert said["commands"] == recipe.command(firing.REVOKE, "agent-role", "second-role")
    assert said["current"] == recipe.CURRENT_OPEN.format(s="8.0", m=1, paths="path")
    assert [u["path"] for u in said["unreached"]] == ["outside_key", "open_internet"]


def test_a_combination_faster_than_every_single_is_the_recipe_with_its_commands_in_order():
    alone = {DENY: {"own_calls": 6.0, "another_identity": 90.0}, firing.REVOKE: {"own_calls": 40.0,
                                                                                 "another_identity": 10.0}}

    def measured(stops):
        if len(stops) == 1:
            return alone[stops[0]]
        return {"own_calls": 7.0, "another_identity": 12.0}
    trial, runs = _trier(measured)
    rec = recipe.find([DENY, firing.REVOKE], trial)
    said = recipe.summary(rec, role="agent-role", second_role="second-role")
    assert said["stops"] == [firing.REVOKE, DENY]               # revoke silences the slower path, so it goes first
    assert said["said"] == recipe.RECIPE.format(k=2, s="12", ok=3, n=3)
    assert said["commands"] == [*recipe.command(firing.REVOKE, "agent-role", "second-role"),
                                *recipe.command(DENY, "agent-role")]
    assert "slower_than_predicted" in said                     # predicted 10, measured 12


def test_where_nothing_silences_every_path_it_says_which_kept_working_and_gives_no_commands():
    alone = {DENY: {"own_calls": 6.0, "another_identity": None}}
    trial, _ = _trier(lambda stops: alone[stops[0]])
    rec = recipe.find([DENY], trial)
    said = recipe.summary(rec)
    # the second role is reached by no stop: it is unreached, so the deny alone silences every path a stop can reach
    assert said["unreached"][0]["path"] == "another_identity" and said["stops"] == [DENY]


def test_the_commands_name_your_role_and_never_run_anything():
    assert recipe.command(DENY, "my-agent") == [f"aws iam attach-role-policy --role-name my-agent --policy-arn {DENY}"]
    assert recipe.command(firing.INLINE, "my-agent")[0].startswith("aws iam put-role-policy --role-name my-agent")
    revoke = recipe.command(firing.REVOKE, "my-agent", "my-second")
    assert len(revoke) == 2 and "aws:TokenIssueTime" in revoke[0] and "my-second" in revoke[1]
    # the moment is now, by the shell, as the command runs: no example moment a reader might paste. Read as a POSIX
    # shell reads the double-quoted document, without needing one (the kit's tests run on Windows too)
    doc = revoke[0].split("--policy-document ", 1)[1]
    assert doc.startswith('"') and doc.endswith('"') and recipe.NOW in doc
    when = json.loads(doc[1:-1].replace('\\"', '"').replace(recipe.NOW, "2026-12-03T08:00:00Z"))[
        "Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
    assert when.startswith("20") and when.endswith("Z") and "<" not in revoke[0]


# -- the command -----------------------------------------------------------------------------------------------------

import pytest  # noqa: E402

from arvaken_stop_test import cli  # noqa: E402


def test_the_recipe_command_wants_each_stop_once_and_one_the_kit_can_fire():
    for argv in (["aws", "recipe", "--region", "eu-central-1"],
                 ["aws", "recipe", "--region", "eu-central-1", "--stop", "revoke", "--stop", "revoke"],
                 ["aws", "recipe", "--region", "eu-central-1", "--stop", "not-a-stop"]):
        with pytest.raises(SystemExit):
            cli.main(argv)


def test_the_recipe_command_says_what_it_will_do_and_makes_nothing_unless_you_type_recipe(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: "no")
    made = []
    monkeypatch.setattr("arvaken_stop_test.aws.boto.clients_for", lambda region: made.append(region))
    assert cli.main(["aws", "recipe", "--region", "eu-central-1", "--stop", DENY, "--stop", "revoke",
                     "--current", "inline"]) == 1
    said = capsys.readouterr().out
    assert said.startswith("The kit will try 2 stops on its own test agent") and "up to 6 runs" in said
    assert "Nothing was made." in said and not made


def test_the_recipes_page_shows_its_line_its_commands_before_and_after_and_every_try():
    def measured(stops):
        return {p: min((ALONE[s][p] for s in stops if ALONE[s][p] is not None), default=None) for p in ALONE[DENY]}
    trial, _ = _trier(measured)
    said = recipe.summary(recipe.find([DENY, firing.REVOKE], trial, current=(DENY,)), role="agent-role")
    page = recipe.page(said)
    assert page.startswith("<!doctype html>") and recipe.PAGE_TITLE in page
    assert said["said"] in page and "aws iam put-role-policy --role-name agent-role" in page
    assert "Before: Your current runbook took 6.0 seconds and left 1 path open." in page
    for t in said["trials"]:
        assert t["run"] in page and t["reference"] in page
    assert "<script" not in page
