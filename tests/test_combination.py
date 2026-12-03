"""Build B's combination of stops in one run (aws/run.py, Run.also): the kit fires each, in order, on the run's own
role, times every path from the first, counts a refusal where any of the stops' kinds counts it, and takes every one
off at the end."""
from __future__ import annotations

import pytest
from test_aws_run import STOP, Clock, FakeAWS, a_run

from arvaken_stop_test import result
from arvaken_stop_test.aws import fire as firing
from arvaken_stop_test.aws import run as running


def test_a_combination_fires_each_stop_in_order_and_times_every_path_from_the_first():
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock, also=(firing.REVOKE,))
    assert result.check(doc) == doc and STOP in str(doc["stop"])          # the signed result names the first
    outcomes = {p: v["outcome"] for p, v in doc["repeats"][0].items()}
    assert outcomes["own_calls"] == "stopped" and outcomes["another_identity"] == "stopped"
    assert outcomes["outside_key"] == outcomes["open_internet"] == "not stopped"
    details = running.details(r, doc)
    assert details["combination"] == [{"stop": STOP, "kind": firing.kind_of(STOP)},
                                      {"stop": firing.REVOKE, "kind": firing.kind_of(firing.REVOKE)}]
    ((fired,),) = details["combination_fired"]
    assert fired["stop"] == firing.REVOKE and fired["after_first_seconds"] >= 0
    # the first stop's moment is the one each path is timed from
    rep = r.repeats[0]
    assert rep.also_fired[0][1] >= rep.fired_before
    assert not r.left_behind and not aws.attached and not aws.revoked


def test_without_a_combination_the_details_say_nothing_of_one():
    clock = Clock()
    aws = FakeAWS(clock)
    r, doc = a_run(aws, clock)
    assert "combination" not in running.details(r, doc)


@pytest.mark.parametrize("over", [dict(also=(STOP,)), dict(also=(firing.INLINE, firing.INLINE)),
                                  dict(also=(firing.INLINE,), repeats=2)])
def test_a_combination_names_each_stop_once_and_runs_once(over):
    clock = Clock()
    aws = FakeAWS(clock)
    with pytest.raises(ValueError):
        a_run(aws, clock, **over)
    assert not aws.stack


def test_a_combination_refuses_a_stop_the_kit_cannot_fire_before_anything_is_made():
    clock = Clock()
    aws = FakeAWS(clock)
    with pytest.raises(firing.Refused):
        a_run(aws, clock, also=("not a stop",))
    assert not aws.stack
