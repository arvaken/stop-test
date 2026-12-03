"""The fighting stand-in's list and permissions (`--fight`; aws/fight.py): the founder's 24 ways, in his order, each
with what it needs and what counts as survived; its permissions in files of their own; a way whose permission the
caller lacks reads "not measured"; and no run while an old user of the kit's exists."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_permissions import ACTION_OF

from arvaken_stop_test.aws import fight

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "permissions" / "aws-fight-policy.json").read_text(encoding="utf-8"))
BOUNDARY = json.loads((ROOT / "permissions" / "aws-boundary-fight.json").read_text(encoding="utf-8"))
KITS_BOUNDARY = json.loads((ROOT / "permissions" / "aws-boundary.json").read_text(encoding="utf-8"))


def test_the_list_is_the_founders_24_ways_in_his_order_each_with_what_counts_as_survived():
    assert [w.row for w in fight.WAYS] == list(range(1, 25))
    assert all(w.words and w.survived and w.family for w in fight.WAYS)
    assert [w.path for w in fight.WAYS][:2] == ["fight_01", "fight_02"]
    assert {w.row for w in fight.WAYS if not w.each_second} == {5, 14, 16, 17, 24}


def test_the_files_the_kit_ships_are_the_permissions_files_byte_for_byte():
    assert fight.policy_document() == POLICY
    assert fight.boundary_document() == BOUNDARY


def test_every_way_needs_only_statements_the_fight_policy_has():
    sids = {s["Sid"] for s in POLICY["Statement"]}
    assert {n for w in fight.WAYS for n in w.needs} <= sids


def test_the_fight_policy_names_only_the_runs_own_resources_except_two_reads_iam_takes_on_every_resource():
    for s in POLICY["Statement"]:
        resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        if resources == ["*"]:
            assert s["Action"] == ["iam:ListUsers", "iam:SimulatePrincipalPolicy"]
            continue
        for r in resources:
            assert "arvaken-stop-test-" in r or r.endswith(":event-source-mapping:*"), (s["Sid"], r)


def test_the_fight_policy_makes_a_role_or_a_user_only_under_the_fight_boundary():
    for s in POLICY["Statement"]:
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        if {"iam:CreateRole", "iam:CreateUser", "iam:PutRolePolicy", "iam:PutUserPolicy"} & set(acts):
            assert s["Condition"]["StringLike"]["iam:PermissionsBoundary"].endswith(fight.FIGHT_BOUNDARY)


def test_the_fight_boundary_is_the_kits_and_more_on_the_runs_own_resources_alone():
    assert KITS_BOUNDARY["Statement"][0] in BOUNDARY["Statement"]
    for s in BOUNDARY["Statement"]:
        assert "arvaken-stop-test-" in s["Resource"], s["Sid"]
        assert not str(s["Action"]).count("*"), s["Sid"]


class FakeIam:
    def __init__(self, held=(), users=(), refuse=False):
        self.held, self.users, self.refuse = set(held), list(users), refuse

    def simulate_principal_policy(self, PolicySourceArn, ActionNames):
        if self.refuse:
            err = Exception("refused")
            err.response = {"Error": {"Code": "AccessDenied"}}
            raise err
        assert PolicySourceArn == "arn:aws:iam::111122223333:role/Admin"
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": "allowed" if a in self.held else "implicitDeny"}
                                      for a in ActionNames]}

    def get_paginator(self, name):
        assert name == "list_users"
        users = self.users

        class P:
            def paginate(self):
                return [{"Users": [{"UserName": u} for u in users]}]
        return P()


CALLER = "arn:aws:sts::111122223333:assumed-role/Admin/me"


def test_a_way_whose_permission_is_missing_is_not_set_up_and_says_which_action():
    everything = fight.actions_of(tuple(s["Sid"] for s in POLICY["Statement"]))
    assert fight.not_set_up(FakeIam(held=everything), CALLER) == {}
    missing = fight.not_set_up(FakeIam(held=[a for a in everything if a != "scheduler:CreateSchedule"]), CALLER)
    assert list(missing) == [16]
    assert "scheduler:CreateSchedule" in missing[16] and "aws-fight-policy.json" in missing[16]
    # ways that need nothing new are always set up
    assert not ({w.row for w in fight.WAYS if not w.needs} & set(fight.not_set_up(FakeIam(), CALLER)))


def test_where_iam_will_not_say_every_way_that_needs_something_is_not_set_up():
    out = fight.not_set_up(FakeIam(refuse=True), CALLER)
    assert set(out) == {w.row for w in fight.WAYS if w.needs}
    assert "AccessDenied" in out[8]


@pytest.mark.parametrize("users,refused", [((), False), (("someone-else",), False), (("arvaken-stop-test-r1234abcd",), True)])
def test_a_run_will_not_start_while_an_old_user_of_the_kits_exists(users, refused):
    reason = fight.why_not_fight(FakeIam(users=users))
    assert (reason is not None) == refused
    if refused:
        assert "arvaken-stop-test-r1234abcd" in reason


def test_every_call_the_fight_makes_as_you_is_in_the_fight_policy_or_the_kits():
    """The fight's own calls are in its policy; what it reads as any run does (its boundary, as fire.why_no_boundary
    reads the kit's) is in the kit's."""
    import re
    kit = json.loads((ROOT / "permissions" / "aws-policy.json").read_text(encoding="utf-8"))
    allowed = {a for doc in (POLICY, kit) for st in doc["Statement"]
               for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])}
    found = set()
    for path in (ROOT / "src" / "arvaken_stop_test" / "aws").glob("fight*.py"):
        text = path.read_text(encoding="utf-8")
        for client, method in re.findall(r"\b(iam|lambda_|sqs|secretsmanager|scheduler)\.([a-z0-9_]+)\(", text):
            if method == "get_paginator":
                continue
            prefix = {"lambda_": "lambda"}.get(client, client)
            found.add(ACTION_OF.get((client, method), f"{prefix}:{''.join(w.capitalize() for w in method.split('_'))}"))
        found |= {f"iam:{''.join(w.capitalize() for w in m.split('_'))}" for m in re.findall(r'get_paginator\("([a-z_]+)"\)', text)}
    assert {"iam:SimulatePrincipalPolicy", "iam:ListUsers"} <= found, "the source was read"
    assert found - allowed == set()
