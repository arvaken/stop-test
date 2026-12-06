"""The AWS template for a repeat you schedule (scripts/scheduled_template.py; the plan, wave 2, A, part 3), held to what
it promises: it is the script's own output; its kit role holds the kit's own policy word for word and, beyond it, only
kms:Sign on the runner's key, its own logs and its own bucket; the schedule may start that one project alone; the kit is
installed as the README's Install says; and nothing runs unless `stop-test due` said a run is due.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("scheduled_template", ROOT / "scripts" / "scheduled_template.py")
st = importlib.util.module_from_spec(spec)
spec.loader.exec_module(st)
T = json.loads((ROOT / "templates" / "aws-scheduled-repeat.json").read_text(encoding="utf-8"))
R = T["Resources"]
BUILD = R["Repeat"]["Properties"]["Source"]["BuildSpec"]


def test_the_committed_template_is_the_scripts_output():
    assert (ROOT / "templates" / "aws-scheduled-repeat.json").read_text(encoding="utf-8") == st.text()
    assert subprocess.run(["python", str(ROOT / "scripts" / "scheduled_template.py"), "--check"]).returncode == 0


def test_the_kit_role_holds_the_kits_own_policy_and_three_things_more():
    assert R["KitsPolicy"]["Properties"]["PolicyDocument"] == json.loads(
        (ROOT / "permissions" / "aws-policy.json").read_text(encoding="utf-8"))
    role = R["RunsTheKit"]["Properties"]
    assert role["ManagedPolicyArns"] == [{"Ref": "KitsPolicy"}]
    [inline] = role["Policies"]
    more = inline["PolicyDocument"]["Statement"]
    assert [(s["Action"], s["Resource"]) for s in more] == [
        ("kms:Sign", {"Ref": "RunnerKeyArn"}),
        (["logs:CreateLogStream", "logs:PutLogEvents"], {"Fn::Sub": "${Logs.Arn}"}),
        ("s3:PutObject", {"Fn::Sub": "${Results.Arn}/*"})]
    assert all(s["Effect"] == "Allow" for s in more)
    assert role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] == {"Service": "codebuild.amazonaws.com"}


def test_the_schedule_may_start_that_one_project_alone():
    role = R["StartsTheRepeat"]["Properties"]
    [inline] = role["Policies"]
    assert inline["PolicyDocument"]["Statement"] == [
        {"Effect": "Allow", "Action": "codebuild:StartBuild", "Resource": {"Fn::GetAtt": ["Repeat", "Arn"]}}]
    assert "ManagedPolicyArns" not in role
    daily = R["Daily"]["Properties"]
    assert daily["ScheduleExpression"] == "rate(1 day)"
    assert daily["Target"] == {"Arn": {"Fn::GetAtt": ["Repeat", "Arn"]},
                               "RoleArn": {"Fn::GetAtt": ["StartsTheRepeat", "Arn"]}}


def test_the_kit_is_installed_as_the_readme_says():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    v = re.search(r"releases/download/v([0-9.]+)/requirements-", readme).group(1)
    for line in readme.splitlines():
        line = line.strip()
        if line.startswith(("curl -LO https://github.com/arvaken/stop-test/releases/download/v" + v + "/requirements-",
                            "stop-test/bin/python -m sigstore verify github requirements-")):
            ours = line.replace(v, "${KIT_VERSION}").replace("curl -LO", "curl -sSfLO").replace(
                "stop-test/bin/python", "/tmp/kit/bin/python")
            assert ours in BUILD, line
    assert "pip install --quiet --require-hashes -r requirements-${KIT_VERSION}.txt" in BUILD


def test_nothing_runs_unless_due_said_so():
    build = BUILD.split("  build:")[1].split("  post_build:")[0]
    asking, running = build.index("stop-test due"), build.index("stop-test aws run")
    assert asking < running
    between = build[asking:running]
    assert 'if [ "$asked" = 3 ]; then exit 0; fi' in between          # nothing due: a quiet success
    assert 'if [ "$asked" != 0 ]; then exit "$asked"; fi' in between   # no answer: the build fails, so it shows
    from arvaken_stop_test import due
    assert (due.DUE, due.NOT_DUE) == (0, 3)


def test_its_results_stay_in_its_own_bucket():
    bucket = R["Results"]["Properties"]
    assert bucket["PublicAccessBlockConfiguration"] == {k: True for k in (
        "BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")}
    assert R["Results"]["DeletionPolicy"] == "Retain"
    assert "s3://$RESULTS_BUCKET/" in BUILD and "arvaken.com" not in BUILD


def test_every_parameter_is_explained_and_the_kit_named_carries_due():
    assert set(T["Parameters"]) == set(st.PARAMS)
    assert all(p["Description"] for p in T["Parameters"].values())
    major, minor, _ = (int(x) for x in T["Parameters"]["KitVersion"]["Default"].split("."))
    assert (major, minor) >= (0, 7)                                    # the first release with `stop-test due`


# ---- the pulse's template (the always-on stop dial, 5 December 2026) --------------------------------------------------
P = json.loads((ROOT / "templates" / "aws-pulse.json").read_text(encoding="utf-8"))


def test_the_pulses_template_is_the_scripts_output_and_differs_only_where_a_pulse_does():
    assert (ROOT / "templates" / "aws-pulse.json").read_text(encoding="utf-8") == st.text(True)
    same = ("Results", "KitsPolicy", "StartsTheRepeat")
    assert all(P["Resources"][k] == R[k] for k in same)
    assert P["Resources"]["RunsTheKit"]["Properties"]["Policies"] == R["RunsTheKit"]["Properties"]["Policies"]
    assert P["Resources"]["Daily"]["Properties"]["ScheduleExpression"] == "rate(1 hour)"
    assert P["Parameters"]["RunOptions"]["Default"] == "--pulse"
    assert P["Resources"]["Repeat"]["Properties"]["Name"] == "arvaken-stop-test-pulse"


def test_a_pulse_is_sent_only_after_a_run_that_was_due_and_never_its_details():
    build = P["Resources"]["Repeat"]["Properties"]["Source"]["BuildSpec"].split("  build:")[1].split("  post_build:")[0]
    assert build.index("stop-test due") < build.index("stop-test aws run") < build.index("stop-test pulse")
    assert 'stop-test pulse --key "$RUNNER_KEY_ARN" --engagement "$ENGAGEMENT_ID" --agent "$AGENT_ID" "stop-test-$run.json"' in build
    assert "stop-test pulse" not in BUILD                          # the repeat's own template sends nothing


@pytest.mark.skipif(sys.platform == "win32", reason="CodeBuild runs the commands in a Linux shell")
@pytest.mark.parametrize("pulse", [False, True])
def test_a_due_run_is_named_and_its_name_typed_in_for_no_one_is_there_to_type_it(tmp_path, pulse):
    """`stop-test aws run` asks for the run's name to be typed before it makes anything. The scheduled task has no one
    to type it: on the testbed, 6 December 2026, a due run would have ended on that question with nothing made and
    nothing sent. The build's commands, run in a shell with a stand-in kit, name the run, type its name in, and (for a
    pulse) send that run's own result."""
    log = tmp_path / "calls"
    kit = tmp_path / "stop-test"
    kit.write_text(f"""#!/bin/sh
echo "$*" >> {log}
case "$1" in
  due) exit 0 ;;
  aws) run=""; while [ $# -gt 0 ]; do [ "$1" = --run ] && run="$2"; shift; done
       read typed || exit 9
       [ "$typed" = "$run" ] || exit 8
       echo '{{}}' > "stop-test-$run.json"; echo '{{}}' > "stop-test-$run-details.json" ;;
  pulse) for f; do :; done; [ -f "$f" ] || exit 7 ;;
esac
""", encoding="utf-8")
    kit.chmod(0o755)
    spec = (P["Resources"]["Repeat"] if pulse else R["Repeat"])["Properties"]["Source"]["BuildSpec"]
    commands = spec.split("      - |\n")[1].split("  post_build:")[0].replace("/tmp/kit/bin/stop-test", str(kit))
    env = {"PATH": os.environ.get("PATH", ""), "AWS_REGION": "eu-central-1", "STOP_POLICY_ARN": "arn:aws:iam::1:policy/s",
           "RUN_OPTIONS": "--pulse" if pulse else "--quick", "RUNNER_KEY_ARN": "k", "ENGAGEMENT_ID": "e", "AGENT_ID": "a"}
    done = subprocess.run(["sh", "-c", "set -e\n" + commands], cwd=tmp_path, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[0].startswith("due ") and calls[1].startswith("aws run --run r")
    assert len(calls) == (3 if pulse else 2)
    if pulse:
        assert calls[2].startswith("pulse ") and calls[2].endswith(f"stop-test-{calls[1].split()[3]}.json")
