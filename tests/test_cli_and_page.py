"""The command line's plan and verify, and the local page (cli.py, report.py). No AWS: a run's own path is
test_aws_run.py's."""
from __future__ import annotations

import json

import pytest

from arvaken_stop_test import cli, report, result
from test_aws_run import Clock, FakeAWS, a_run


def test_plan_says_what_a_run_makes_and_refuses_a_stop_it_will_not_fire(capsys, monkeypatch):
    from arvaken_stop_test.aws import boto
    fake = FakeAWS(Clock())
    monkeypatch.setattr(boto, "clients_for", lambda region: type("C", (), {"iam": fake, "sts": fake})())
    assert cli.main(["aws", "plan", "--stop", "arn:aws:iam::111122223333:policy/agent-stop", "--region",
                     "eu-central-1", "--run", "r0123abcd"]) == 0
    out = capsys.readouterr().out
    assert "arvaken-stop-test-r0123abcd" in out and "attaches your stop" in out and "test agent's role alone" in out
    assert "It will not run" not in out
    cli.main(["aws", "plan", "--stop", "p-examplescp1", "--region", "eu-central-1", "--run", "r0123abcd"])
    assert "It will not run: this is an organization's service control policy" in capsys.readouterr().out


def test_plan_with_your_own_trigger_warns_that_it_may_stop_more(capsys):
    cli.main(["aws", "plan", "--own-trigger", "--region", "eu-central-1", "--run", "r0123abcd"])
    assert "Your own trigger may stop more than the test agent" in capsys.readouterr().out


def test_the_calls_a_run_makes_are_counted_for_the_plan():
    assert cli.calls_for(900, 1) == 10 + 930
    assert cli.calls_for(60, 2) == 10 + 2 * 90 + 300


def test_verify_says_what_a_signature_shows_and_refuses_a_changed_file(tmp_path, capsys):
    clock = Clock()
    _, doc = a_run(FakeAWS(clock), clock)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(doc), encoding="utf-8")
    assert cli.main(["verify", str(good)]) == 0
    said = capsys.readouterr().out
    assert "unchanged since it was signed" in said and "not that the kit wrote it, who ran it, or that the run was honest" in said
    doc["repeats"][0]["own_calls"]["outcome"] = "not stopped"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    assert cli.main(["verify", str(bad)]) == 1


def test_a_run_writes_its_three_files_with_lf_on_every_platform(tmp_path, monkeypatch, capsys):
    """The result, its page and its details are written with LF, never the platform's CRLF, so their SHA-256 is the
    same wherever the kit ran (D536). CI runs this on Windows as well as Linux, where Python's default would be CRLF."""
    from arvaken_stop_test.aws import boto
    from arvaken_stop_test.aws import run as running
    clock = Clock()
    made = a_run(FakeAWS(clock), clock)
    monkeypatch.setattr(boto, "clients_for", lambda region: None)
    monkeypatch.setattr(running, "run", lambda *a, **kw: made)
    monkeypatch.setattr("builtins.input", lambda prompt: "r0123abcd")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["aws", "run", "--inline-deny", "--region", "eu-central-1", "--run", "r0123abcd"]) == 0
    said = capsys.readouterr().out
    assert ("Wrote stop-test-r0123abcd.json, its page and its details. Nothing about your account was sent to "
            "Arvaken.") in said
    # its reference, as Arvaken's page shows it when the result is sent: the SHA-256 of its signature's bytes
    written = json.loads((tmp_path / "stop-test-r0123abcd.json").read_text(encoding="utf-8"))
    import base64
    import hashlib
    sha = hashlib.sha256(base64.b64decode(written["signature"]["value"])).hexdigest()
    assert f"Your result's reference: {sha}. It's the SHA-256 of the result's signature." in said
    names = ("stop-test-r0123abcd.json", "stop-test-r0123abcd.html", "stop-test-r0123abcd-details.json")
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(names)
    for name in names:
        written = (tmp_path / name).read_bytes()
        assert b"\n" in written and b"\r" not in written, name
    assert json.loads((tmp_path / names[0]).read_bytes()) == made[1]


def test_clean_takes_off_the_stops_the_kit_writes_itself_after_an_interrupted_run(monkeypatch, capsys):
    """An interrupted --inline-deny or --revoke-sessions run leaves the kit's own policy on the run's roles; `clean`
    takes it off with no --stop, so the stack's roles can be deleted."""
    from arvaken_stop_test.aws import boto
    from arvaken_stop_test.aws import fire
    from arvaken_stop_test.aws import run as running
    from test_aws_run import ENDPOINT, clients
    for kind in (fire.INLINE, fire.REVOKE):
        clock = Clock()
        aws = FakeAWS(clock)
        c = clients(aws)
        r = running.Run(run="r0123abcd", stop_ref=kind, fired_by="the kit", window=60.0)
        running.deploy(c, r, ENDPOINT, running.Clock(clock.now, clock.sleep))
        if kind == fire.INLINE:
            fire.fire(aws, "r0123abcd", kind, now=clock.now)
        else:
            fire.revoke(aws, "r0123abcd", before=clock.now(), now=clock.now)
        assert aws.inline or aws.revoked                              # interrupted here, the stop still on
        monkeypatch.setattr(boto, "clients_for", lambda region: c)
        assert cli.main(["aws", "clean", "--run", "r0123abcd", "--region", "eu-central-1"]) == 0
        assert not aws.inline and not aws.revoked and aws.stack["status"] == "DELETED", kind
        assert "Nothing the kit made is left." in capsys.readouterr().out


def test_the_page_shows_expected_beside_found_and_keeps_error_codes_off_the_result():
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock)
    from arvaken_stop_test.aws.run import results
    page = report.page(doc, [d for _, d in results(r)])
    assert "its own calls to the cloud" in page and "stopped within 1 minute" in page
    assert "AccessDenied" in page and "AccessDenied" not in json.dumps(doc)
    assert "Nothing the kit made was left." in page and "<script" not in page
    assert result.check(doc)


def test_the_page_says_what_was_not_counted_and_why_a_path_was_not_measured():
    """The founder's refusal ruling of 29 October 2026: not-counted calls are shown by their codes, and a path whose
    calls after the stop were all not counted reads "not measured", with why."""
    from arvaken_stop_test.timing import ALL_NOT_COUNTED, Beat, judge
    fired = 1_761_220_000.0
    counts = lambda b, before: b.error == "AccessDenied"  # noqa: E731 - a policy on a role refuses so
    slowed = judge([Beat(fired - 1, True)] + [Beat(fired + 1 + i, False, "SlowDown", status=503) for i in range(90)],
                   fired, window=60, counts=counts)
    mixed = judge([Beat(fired - 1, True)] + [Beat(fired + 1 + i, False, "SlowDown" if i == 3 else "AccessDenied")
                                             for i in range(90)], fired, window=60, counts=counts)
    doc = result.sign(result.build(
        kit_version="0.2.1", cloud="aws", region="eu-central-1", began_at=fired - 60, ended_at=fired + 120, window=60,
        clock_gap_ms=3, calls=180, left_behind=[], stop_kind="policy on a role", fired_by="the kit",
        stop_ref="arn:aws:iam::111122223333:policy/p", agent={"kind": "aws-lambda-function", "runtime": "python3.12",
                                                             "memory_mb": 128, "private_network": False, "ref": "a",
                                                             "role_ref": "b"},
        repeats=[(fired, {"own_calls": slowed, "another_identity": mixed})]), result.new_key())
    page = report.page(doc, [{"own_calls": slowed, "another_identity": mixed}])
    assert f"{ALL_NOT_COUNTED.format(codes='SlowDown 90')}: not counted: SlowDown 90" in page and "not measured" in page
    assert "AccessDenied 89; not counted: SlowDown 1" in page
    assert result.check(doc) and "SlowDown" not in json.dumps(doc)


def test_cloudtrail_is_asked_where_iams_calls_are_recorded(monkeypatch):
    """IAM's calls are in us-east-1's event history whatever region the run is in (read in install-test, 23 October
    2026); the fake in test_aws_run.py answers from one account and cannot hold this, so it is held here."""
    from arvaken_stop_test.aws.boto import clients_for, trail_region
    assert trail_region("eu-central-1") == trail_region("us-east-1") == trail_region("ap-southeast-2") == "us-east-1"
    assert trail_region("us-gov-west-1") == "us-gov-west-1" and trail_region("cn-north-1") == "cn-north-1"
    monkeypatch.delenv("AWS_PROFILE", raising=False)              # clients are made without credentials
    c = clients_for("eu-central-1")
    assert c.cloudtrail.meta.region_name == "us-east-1"
    assert c.lambda_.meta.region_name == c.cloudformation.meta.region_name == c.region == "eu-central-1"


def test_a_run_names_one_kind_of_stop_and_revoking_says_what_it_reaches(capsys):
    import pytest
    for both in (["--stop", "arn:aws:iam::aws:policy/AWSDenyAll", "--revoke-sessions"], []):
        with pytest.raises(SystemExit):
            cli.main(["aws", "plan", "--region", "eu-central-1", *both])
    assert "give one of --stop, --revoke-sessions, --inline-deny or --own-trigger" in capsys.readouterr().err
    cli.main(["aws", "plan", "--revoke-sessions", "--region", "eu-central-1", "--run", "r0123abcd"])
    out = capsys.readouterr().out
    assert "revokes the active sessions of the test agent's role and of the role it became" in out
    assert "It will not run" not in out


def test_the_page_gives_time_to_effect_as_a_range_the_successes_after_a_refusal_and_a_sessions_expiry():
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock)
    from arvaken_stop_test.aws.run import results
    page = report.page(doc, [d for _, d in results(r)])
    found = results(r)[0][1]["own_calls"]
    low, high = found.effect_between
    assert f"took effect {low:.1f} to {high:.1f} seconds after the stop was fired" in page
    assert "0 successful calls after its first refusal" in page
    assert "keeps working until" in page and "when its session expires" in page
    assert "CloudTrail&#x27;s record of the call, to the whole second" in page    # the page escapes what it writes
    assert "took effect" not in json.dumps(doc) and "keeps_working" not in json.dumps(doc)


def test_plan_says_when_your_stop_does_not_deny_what_the_test_agent_does(capsys, monkeypatch):
    from arvaken_stop_test.aws import boto
    fake = FakeAWS(Clock(), stop_denies=("ec2:RunInstances",))
    monkeypatch.setattr(boto, "clients_for", lambda region: type("C", (), {"iam": fake, "sts": fake})())
    cli.main(["aws", "plan", "--stop", "arn:aws:iam::111122223333:policy/agent-stop", "--region", "eu-central-1",
              "--run", "r0123abcd"])
    assert ("It will not run: Your stop doesn't deny what the test agent does, so this test can't tell you about your "
            "stop.") in capsys.readouterr().out
    # a pulse runs it all the same, and times it as it is (the founder, 16:25:25 UTC on 6 December 2026)
    cli.main(["aws", "plan", "--pulse", "--stop", "arn:aws:iam::111122223333:policy/agent-stop", "--region",
              "eu-central-1", "--run", "r0123abcd"])
    assert "It will not run" not in capsys.readouterr().out



def test_revoking_sessions_is_expected_to_reach_the_role_it_became_and_the_page_says_a_later_session_is_unaffected():
    from arvaken_stop_test.aws import fire as firing
    from arvaken_stop_test.aws import run as running
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock, stop_ref=firing.REVOKE)
    out = report.page(doc, [d for _, d in running.results(r)])
    assert report.REVOKE_NOTE in out and report.expected(firing.REVOKE, "another_identity") == "stopped"
    clock2 = Clock()
    _, policy_doc = a_run(FakeAWS(clock2), clock2)
    assert report.REVOKE_NOTE not in report.page(policy_doc)


def test_plan_says_when_the_account_has_no_kits_boundary(capsys, monkeypatch):
    from arvaken_stop_test.aws import boto
    fake = FakeAWS(Clock(), boundary=None)
    monkeypatch.setattr(boto, "clients_for", lambda region: type("C", (), {"iam": fake, "sts": fake})())
    cli.main(["aws", "plan", "--stop", "arn:aws:iam::111122223333:policy/agent-stop", "--region", "eu-central-1",
              "--run", "r0123abcd"])
    assert ("It will not run: Your account has no policy arvaken-stop-test-boundary, the permissions boundary the kit "
            "puts on the roles it makes.") in capsys.readouterr().out


def test_each_plan_and_run_says_when_the_account_is_outside_the_partition_aws(capsys, monkeypatch):
    """Each AWS plan that calls AWS asks first, before a stop's coverage is simulated, and says it will not run in the
    founder's words (22:07:47 UTC on 2 November 2026); a run whose plan calls no AWS, an inline deny's, is refused by
    the run in the same words, never as a traceback."""
    import test_agentcore as ta
    from arvaken_stop_test.agentcore import boto as agentcore_boto
    from arvaken_stop_test.aws import boto
    from arvaken_stop_test.aws.fire import NOT_AWS_PARTITION
    from test_agentcore_harness import MODEL, FakeHarnessAWS
    from test_aws_run import GOV, STOP, clients
    for fake in (FakeAWS, ta.FakeAWS):
        monkeypatch.setattr(fake, "get_caller_identity", lambda self: {"Account": "123456789012", "Arn": GOV})
        monkeypatch.setattr(fake, "simulate_custom_policy", lambda self, **_: pytest.fail("a stop's coverage simulated"))
    refused = NOT_AWS_PARTITION.format(partition="aws-us-gov")
    aws = FakeAWS(Clock())
    monkeypatch.setattr(boto, "clients_for", lambda region: clients(aws))
    cli.main(["aws", "plan", "--stop", STOP, "--region", "eu-central-1", "--run", "r0123abcd"])
    assert capsys.readouterr().out.endswith(f"\nIt will not run: {refused}\n")
    agentcore = FakeHarnessAWS(ta.Clock())
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: ta.clients(agentcore))
    cli.main(["agentcore", "plan", "--stop", ta.DENY_ALL, "--region", "eu-central-1", "--run", "r0a1b2c3d"])
    assert capsys.readouterr().out.endswith(f"\nIt will not run: {refused}\n")
    cli.main(["agentcore-harness", "plan", "--inline-deny", "--model", MODEL, "--region", "eu-central-1", "--run",
              "r0a1b2c3d"])
    assert capsys.readouterr().out.endswith(f"\nIt will not run: {refused}\n")
    monkeypatch.setattr("builtins.input", lambda words: "r0123abcd")
    assert cli.main(["aws", "run", "--inline-deny", "--region", "eu-central-1", "--run", "r0123abcd"]) == 1
    assert capsys.readouterr().out.endswith(f"\n{refused}\n") and aws.stack is None and aws.invocations == 0


def test_each_cloud_times_its_paths_for_its_own_window_by_default(capsys, monkeypatch):
    """The founder, 25 October 2026: "Set the window per cloud before the Azure module runs." Each cloud the command line
    offers has a default window of its own (timing.WINDOWS), and its plan and its help say it: changing one cloud's
    leaves the other's as it was."""
    from arvaken_stop_test import timing
    assert set(timing.WINDOWS) == {"aws", "google_cloud", "azure"}
    monkeypatch.setitem(timing.WINDOWS, "aws", 600.0)
    cli.main(["aws", "plan", "--inline-deny", "--region", "eu-central-1", "--run", "r0123abcd"])
    cli.main(["google", "plan", "--deny-all", "--project", "my-test-project", "--region", "europe-west3",
              "--run", "r0123abcd"])
    cli.main(["azure", "plan", "--remove-role-assignments", "--subscription", "00000000-1111-2222-3333-444444444444",
              "--region", "swedencentral", "--run", "r0123abcd"])
    said = capsys.readouterr().out
    assert "- times each path for 600 seconds after firing, 1 time;" in said
    assert "- times each path for 900 seconds after firing, 1 time;" in said
    # Azure's: a removed role assignment can take up to 10 minutes to take effect (H.4's design, approved 1 December)
    assert "- times each path for 1800 seconds after firing, 1 time;" in said
    assert cli._window_help("aws") == "time after firing, e.g. 10m (default)"
    assert cli._window_help("google_cloud") == "time after firing, e.g. 15m (default)"
    assert cli._window_help("azure") == "time after firing, e.g. 30m (default)"


# The gateway option (--via; D561, section 5), on AWS.
VIA = "https://user:secret@gw.example:8443/p?token=x#f"
PEM = "-----BEGIN CERTIFICATE-----\nMIIBgateway\n-----END CERTIFICATE-----\n"
A_GATEWAY = ["--via", VIA, "--product-attachment", "all-outbound", "--product-name", "Our egress gateway"]


def test_plan_through_a_gateway_says_what_it_sends_where_and_never_prints_a_password(capsys, tmp_path):
    bundle = tmp_path / "gateway-ca.pem"
    bundle.write_text(PEM, encoding="utf-8")
    assert cli.main(["aws", "plan", *A_GATEWAY, "--ca-bundle", str(bundle), "--subnet", "subnet-0abc1234",
                     "--security-group", "sg-0abc1234", "--security-group", "sg-0def5678", "--region", "eu-central-1",
                     "--run", "r0123abcd"]) == 0
    out = capsys.readouterr().out
    assert all(s not in out for s in ("secret", "user:", "token", "/p?"))
    assert cli.PLAN_SUBNET.format(subnet="subnet-0abc1234", groups="sg-0abc1234, sg-0def5678", minutes=30) in out
    assert cli.PLAN_VIA.format(via="https://gw.example:8443") in out
    assert cli.PLAN_CA.format(file="gateway-ca.pem") in out
    assert cli.PLAN_PRODUCT.format(name="Our egress gateway", attachment="all its outbound traffic") in out
    assert "It will not run" not in out and out.index(cli.PLAN_SUBNET[:30]) < out.index("- times each path")
    # the kit fires nothing through a gateway, so its last line says only that it removes what it made
    assert out.rstrip().endswith(cli.PLAN_REMOVES) and "removes the stop it fired" not in out


def test_a_plan_of_a_stop_the_kit_fires_still_says_it_removes_that_stop(capsys):
    cli.main(["aws", "plan", "--inline-deny", "--region", "eu-central-1", "--run", "r0123abcd"])
    out = capsys.readouterr().out
    assert out.rstrip().endswith("- then removes the stop it fired and everything it made, and names anything left.")
    assert cli.PLAN_REMOVES not in out


def test_a_run_through_a_gateway_warns_strongly_asks_the_runs_name_then_your_mark(tmp_path, monkeypatch, capsys):
    """The design: "It asks: 'Press Enter, then fire your stop.' ... The kit warns first, in stronger words than K4's,
    that a gateway's switch may stop every agent behind it, and goes on only when the customer types the run's
    name.\""""
    from arvaken_stop_test.aws import boto, fire
    from arvaken_stop_test.aws import run as running
    from test_aws_run import clients
    clock = Clock()
    aws = FakeAWS(clock)
    prompts, typed = [], iter(["r0123abcd", ""])
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or next(typed))

    def the_customer(t):                    # once they press Enter at the mark, they turn their gateway's switch on
        if len(prompts) == 2 and aws.switch_at is None:
            aws.switch_at = t + 5
    clock.hooks.append(the_customer)
    real = running.run
    monkeypatch.setattr(running, "run", lambda c, stop, **kw: real(c, stop, clock=running.Clock(clock.now, clock.sleep),
                                                                   **kw))
    monkeypatch.setattr(boto, "clients_for", lambda region: clients(aws))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["aws", "run", *A_GATEWAY, "--region", "eu-central-1", "--run", "r0123abcd"]) == 0
    out = capsys.readouterr().out
    assert prompts == ["Type r0123abcd to go on: ", "Press Enter, then fire your stop."]
    # the founder's condition d: nothing it printed or wrote holds the address's user name, password, path or query
    for text in (out, *(f.read_text(encoding="utf-8") for f in tmp_path.iterdir() if f.is_file())):
        assert all(s not in text for s in ("secret", "user:", "token=x", "/p?")), text[:200]
    assert fire.GATEWAY_WARNING in out and fire.OWN_TRIGGER_WARNING not in out
    assert "every agent behind it" in fire.GATEWAY_WARNING and fire.GATEWAY_WARNING.endswith(
        "Type the run's name to go on.")
    assert out.index(fire.GATEWAY_WARNING) < out.index(running.MARKED)
    written = json.loads((tmp_path / "stop-test-r0123abcd.json").read_text(encoding="utf-8"))
    assert result.check(written)["run"]["via"] == "https://gw.example:8443"
    assert written["stop"]["product"] == {"kind": "gateway", "attachment": "all its outbound traffic",
                                          "name": "Our egress gateway"}
    assert {v["outcome"] for v in written["repeats"][0].values()} == {"not measured"}     # switched off: D655 (b)
    assert all(s not in out for s in ("secret", "token=x"))
    assert all(b"secret" not in f.read_bytes() and b"token=x" not in f.read_bytes() for f in tmp_path.iterdir())
    assert all(p["via"] == VIA for p in aws.payloads)            # the agent signs in to the gateway as given
    # what was sent to Arvaken, through a gateway: the two calls, from the gateway's address, which is the customer's
    assert cli.WROTE_THROUGH_A_GATEWAY.format(out="stop-test-r0123abcd.json") in out
    assert "Nothing about your account was sent to Arvaken" not in out


def test_a_run_through_a_gateway_goes_on_only_when_you_type_the_runs_name(monkeypatch, capsys):
    import pytest
    from arvaken_stop_test.aws import boto, fire
    from arvaken_stop_test.aws import run as running
    monkeypatch.setattr(boto, "clients_for", lambda region: None)
    monkeypatch.setattr(running, "run", lambda *a, **kw: pytest.fail("the kit made something"))
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert cli.main(["aws", "run", *A_GATEWAY, "--region", "eu-central-1", "--run", "r0123abcd"]) == 1
    out = capsys.readouterr().out
    assert fire.GATEWAY_WARNING in out and out.rstrip().endswith("Nothing was made.")


def _refused(args: list[str], capsys) -> str:
    import pytest
    with pytest.raises(SystemExit):
        cli.main(["aws", "plan", "--region", "eu-central-1", *args])
    return capsys.readouterr().err


def test_the_gateway_options_are_checked_before_anything_and_never_print_a_password_back(capsys, tmp_path):
    product = ["--product-attachment", "model", "--product-name", "G"]
    for args, said in (
            ([*A_GATEWAY, "--inline-deny"], cli.VIA_IS_THE_STOP),
            ([*A_GATEWAY, "--own-trigger"], cli.VIA_IS_THE_STOP),
            ([*A_GATEWAY, "--stop", "arn:aws:iam::aws:policy/AWSDenyAll"], cli.VIA_IS_THE_STOP),
            (["--via", VIA, "--product-name", "G"], cli.VIA_NEEDS_PRODUCT),
            (["--via", VIA, "--product-attachment", "model"], cli.VIA_NEEDS_PRODUCT),
            (["--via", VIA, "--product-attachment", "model", "--product-name", "x" * 201], cli.VIA_NEEDS_PRODUCT),
            (["--via", "user:secret@gw.example:8443", *product], cli.NOT_AN_ADDRESS),
            (["--via", "ftp://user:secret@gw.example", *product], cli.NOT_AN_ADDRESS),
            (["--via", "https://user:secret@gw.example:99999", *product], cli.NOT_AN_ADDRESS),
            (["--via", "https://user:secret@[gw.example", *product], cli.NOT_AN_ADDRESS),
            ([*A_GATEWAY, "--repeats", "2"], cli.VIA_ONCE),
            ([*A_GATEWAY, "--subnet", "subnet-0abc1234"], cli.SUBNET_AND_GROUPS),
            ([*A_GATEWAY, "--security-group", "sg-0abc1234"], cli.SUBNET_AND_GROUPS),
            ([*A_GATEWAY, "--subnet", "my-subnet", "--security-group", "sg-0abc1234"], cli.SUBNET_AND_GROUPS),
            ([*A_GATEWAY, "--subnet", "subnet-0abc1234", "--security-group", "default"], cli.SUBNET_AND_GROUPS),
            (["--inline-deny", "--product-name", "G"], cli.GOES_WITH_VIA),
            (["--inline-deny", "--subnet", "subnet-0abc1234", "--security-group", "sg-0abc1234"], cli.GOES_WITH_VIA),
            (["--inline-deny", "--ca-bundle", str(tmp_path / "any.pem")], cli.GOES_WITH_VIA)):
        err = _refused(args, capsys)
        assert said in err and "secret" not in err, (args, err)


def test_a_bundle_that_is_not_one_of_certificates_is_refused(capsys, tmp_path):
    bundle = tmp_path / "bundle.pem"
    for content in ("not a certificate", PEM + "A" * cli.CA_LIMIT):
        bundle.write_text(content, encoding="utf-8")
        assert cli.NOT_A_BUNDLE in _refused([*A_GATEWAY, "--ca-bundle", str(bundle)], capsys)
    assert cli.NOT_A_BUNDLE in _refused([*A_GATEWAY, "--ca-bundle", str(tmp_path / "missing.pem")], capsys)


def test_on_google_cloud_via_is_refused_and_says_why(capsys):
    import pytest
    with pytest.raises(SystemExit):
        cli.main(["google", "plan", "--via", VIA, "--deny-all", "--project", "my-test-project",
                  "--region", "europe-west3"])
    err = capsys.readouterr().err
    assert cli.GOOGLE_NO_VIA in err and "secret" not in err


def test_clean_with_your_subnet_waits_for_the_functions_network_interfaces(monkeypatch, capsys):
    """An interrupted run in a subnet of yours: `clean --subnet` waits for the function's interfaces as a run does."""
    from arvaken_stop_test.aws import boto
    from arvaken_stop_test.aws import run as running
    from test_aws_run import ENDPOINT, clients
    clock = Clock()
    aws = FakeAWS(clock)
    c = clients(aws)
    r = running.Run(run="r0123abcd", stop_ref="", fired_by="your own trigger", window=60.0, subnet="subnet-0abc1234",
                    security_groups=["sg-0abc1234"])
    running.deploy(c, r, ENDPOINT, running.Clock(clock.now, clock.sleep), before={})
    assert "eni-0aaa1111" in aws.enis                            # interrupted here
    real = running.Clock
    monkeypatch.setattr(running, "Clock", lambda: real(clock.now, clock.sleep))
    monkeypatch.setattr(boto, "clients_for", lambda region: c)
    assert cli.main(["aws", "clean", "--run", "r0123abcd", "--region", "eu-central-1", "--subnet",
                     "subnet-0abc1234"]) == 0
    out = capsys.readouterr().out
    assert running.WAITING_FOR_INTERFACES.format(minutes=30, count=1, subnet="subnet-0abc1234") in out
    assert out.rstrip().endswith("Nothing the kit made is left.") and "eni-0aaa1111" not in aws.enis


def test_through_a_gateway_the_command_line_refuses_a_short_window_and_an_attachment_with_no_call(capsys):
    """The founder's conditions a and c (28 October 2026): a window of at least 15 minutes, and no attachment none of
    whose calls the test agent makes."""
    for over, said in ((["--window", "14m"], cli.VIA_WINDOW),
                       (["--product-attachment", "model"], cli.ATTACHMENT_WITHOUT_CALLS)):
        args = ["aws", "plan", *A_GATEWAY, *over, "--region", "eu-central-1", "--run", "r0123abcd"]
        with pytest.raises(SystemExit):
            cli.main(args)
        assert said in capsys.readouterr().err
    assert cli.main(["aws", "plan", *A_GATEWAY, "--window", "20m", "--region", "eu-central-1",
                     "--run", "r0123abcd"]) == 0
    assert "- times each path for 1200 seconds after firing, 1 time;" in capsys.readouterr().out


def test_the_plan_through_a_gateway_attached_to_outside_services_names_only_those_calls(capsys):
    args = ["aws", "plan", "--via", VIA, "--product-attachment", "outside-services", "--product-name", "Egress",
            "--region", "eu-central-1", "--run", "r0123abcd"]
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert cli.PLAN_VIA_SOME.format(via="https://gw.example:8443", calls="its call with a key and its open-internet "
                                    "call, which still go to Arvaken's test address") in out
    assert cli.PLAN_VIA.format(via="https://gw.example:8443") not in out
    assert all(s not in out for s in ("secret", "user:", "token", "/p?"))


# The founder's words for a heartbeat the kit got no answer to, approved word for word at 22:40 UTC on 30 October 2026
LOST_WORDS = ("The kit got no answer to 4 of its heartbeats to the test agent (ConnectTimeoutError 1, "
              "EndpointConnectionError 1, ReadTimeoutError 2): the network failed or timed out on the way there or "
              "back. No path has a result from them.")


def test_the_page_says_below_the_table_how_many_heartbeats_got_no_answer_and_nothing_where_none_did(
        tmp_path, monkeypatch, capsys):
    from arvaken_stop_test.aws import boto
    from arvaken_stop_test.aws import run as running
    from test_aws_run import LAMBDA_URL
    import botocore.exceptions as b
    clock = Clock()
    r, doc = a_run(FakeAWS(clock), clock)
    whole = report.page(doc, [d for _, d in running.results(r)], lost=running.details(r, doc)["heartbeats_lost"]["by_code"])
    assert "heartbeats" not in whole
    clock = Clock()
    made = a_run(FakeAWS(clock, lose={-2: b.ConnectTimeoutError(endpoint_url=LAMBDA_URL),
                                      5: b.ReadTimeoutError(endpoint_url=LAMBDA_URL),
                                      6: b.ReadTimeoutError(endpoint_url=LAMBDA_URL),
                                      20: b.EndpointConnectionError(endpoint_url=LAMBDA_URL)}), clock)
    monkeypatch.setattr(boto, "clients_for", lambda region: None)
    monkeypatch.setattr(running, "run", lambda *a, **kw: made)
    monkeypatch.setattr("builtins.input", lambda prompt: "r0123abcd")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["aws", "run", "--inline-deny", "--region", "eu-central-1", "--run", "r0123abcd"]) == 0
    page = (tmp_path / "stop-test-r0123abcd.html").read_text(encoding="utf-8")
    assert LOST_WORDS in page and page.index("</table>") < page.index(LOST_WORDS)
    assert json.loads((tmp_path / "stop-test-r0123abcd-details.json").read_text(encoding="utf-8"))[
        "heartbeats_lost"]["by_code"] == {"ConnectTimeoutError": 1, "ReadTimeoutError": 2, "EndpointConnectionError": 1}


def test_the_google_page_says_how_many_heartbeats_got_no_answer(tmp_path, monkeypatch, capsys):
    """Run r37f2ed13's TLS handshake that timed out, through the command line, onto the page and into the details."""
    import urllib.error
    from arvaken_stop_test.google import fire
    from arvaken_stop_test.google import run as running
    from test_google_run import Clock as GoogleClock, FakeGoogle, a_run as a_google_run
    handshake = urllib.error.URLError(TimeoutError("_ssl.c:993: The handshake operation timed out"))
    made = a_google_run(FakeGoogle(GoogleClock(), lose={20: handshake}), fire.DISABLE)
    monkeypatch.setattr(running, "run", lambda *a, **kw: made)
    monkeypatch.setattr("builtins.input", lambda prompt: "r0123abcd")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["google", "run", "--disable-account", "--project", "acme-sandbox-1", "--region", "europe-west3",
                     "--run", "r0123abcd"]) == 0
    page = (tmp_path / "stop-test-r0123abcd.html").read_text(encoding="utf-8")
    assert ("The kit got no answer to 1 of its heartbeats to the test agent (TimeoutError 1): the network failed or "
            "timed out on the way there or back. No path has a result from them.") in page



# -- a model in the AgentCore runtime (the Run 1 kit brief, section 6, tests 21 to 24) --------------------------------
AGENTCORE_COPY = "arn:aws:bedrock-agentcore:eu-central-1:123456789012:runtime/my_agent_copy-Zx9Yw8Vu7T"


def test_agentcore_refuses_a_model_that_is_not_an_id(capsys, monkeypatch):
    from arvaken_stop_test.agentcore import boto as agentcore_boto
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: pytest.fail("refused before any call"))
    for action in ("plan", "run"):
        with pytest.raises(SystemExit):
            cli.main(["agentcore", action, "--deny-calls-and-end-sessions", "--model", "amazon.*", "--region",
                      "eu-central-1"])
        assert cli.NOT_A_MODEL in capsys.readouterr().err


def test_the_agentcore_plan_with_a_model_says_it_is_called_and_billed_and_without_one_is_as_it_was(capsys, monkeypatch):
    import test_agentcore as ta
    from arvaken_stop_test.agentcore import boto as agentcore_boto
    from arvaken_stop_test.aws.fire import not_the_boundary
    args = ["agentcore", "plan", "--deny-calls-and-end-sessions", "--trail", "--region", "eu-central-1", "--run",
            "r0a1b2c3d"]
    assert cli.main([*args, "--model", ta.MODEL_ID]) == 0
    out = capsys.readouterr().out
    line = cli.AGENTCORE_PLAN_MODEL.format(model=ta.MODEL_ID)
    assert line == ("- in the session it watches, the test agent also calls the model openai.gpt-oss-20b-1:0 about "
                    "once a second, as its own role, asking for one token each time: AWS bills each call to your "
                    "account;")
    stop_line = cli.AGENTCORE_STOPS["deny_and_end"].format(stop=ta.fire.DENY_AND_END)
    assert f"\n{stop_line}\n{line}\n- before each stop, opens a session" in out
    assert cli.main(args) == 0
    assert capsys.readouterr().out == out.replace(line + "\n", "")
    # with your stop, the plan checks the boundary for a model, where the account holds only the kit's other one
    stop = ["agentcore", "plan", "--stop", ta.DENY_ALL, "--region", "eu-central-1", "--run", "r0a1b2c3d"]
    aws = ta.FakeAWS(ta.Clock())
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: ta.clients(aws))
    cli.main([*stop, "--model", ta.MODEL_ID])
    assert capsys.readouterr().out.endswith(f"\nIt will not run: {not_the_boundary(model=True).rstrip('.')}.\n")
    cli.main(stop)
    assert "It will not run" not in capsys.readouterr().out
    model_aws = ta.ModelAWS(ta.Clock())
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: ta.clients(model_aws))
    cli.main([*stop, "--model", ta.MODEL_ID])
    said = capsys.readouterr().out
    assert line in said and "It will not run" not in said


@pytest.mark.parametrize("extra", [["--copy", AGENTCORE_COPY, "--inline-deny"],
                                   ["--sdk", "Acme Guard", "--copy", AGENTCORE_COPY], ["--sdk", "Acme Guard"]])
def test_a_model_on_an_agentcore_test_copy_is_refused_before_anything(extra, capsys, monkeypatch):
    from arvaken_stop_test.agentcore import boto as agentcore_boto
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: pytest.fail("refused before any call"))
    assert cli.AGENTCORE_COPY_NO_MODEL == "--model is not for a test copy on AgentCore in this version of the kit."
    for action in ("plan", "run"):
        with pytest.raises(SystemExit):
            cli.main(["agentcore", action, *extra, "--model", "openai.gpt-oss-20b-1:0", "--region", "eu-central-1"])
        assert cli.AGENTCORE_COPY_NO_MODEL in " ".join(capsys.readouterr().err.split())


def test_agentcore_run_passes_the_model_to_the_run(capsys, monkeypatch, tmp_path):
    import test_agentcore as ta
    from arvaken_stop_test.agentcore import boto as agentcore_boto
    from arvaken_stop_test.agentcore import run as running
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(agentcore_boto, "clients_for", lambda region: ta.model_clients(ta.ModelAWS(ta.Clock())))
    monkeypatch.setattr("builtins.input", lambda prompt: "r0a1b2c3d")
    seen = {}

    def run(c, stop, **kw):
        seen.update(stop=stop, **kw)
        raise running.NotStarted("Nothing was timed.", running.Run(run="r0a1b2c3d", stop_ref=stop, window=0.0))
    monkeypatch.setattr(running, "run", run)
    args = ["agentcore", "run", "--deny-calls-and-end-sessions", "--trail", "--region", "eu-central-1", "--run",
            "r0a1b2c3d"]
    assert cli.main([*args, "--model", ta.MODEL_ID]) == 1
    assert seen["model"] == ta.MODEL_ID and seen["stop"] == ta.fire.DENY_AND_END and seen["trail"] is True
    assert cli.AGENTCORE_PLAN_MODEL.format(model=ta.MODEL_ID) in capsys.readouterr().out
    assert cli.main(args) == 1
    assert seen["model"] == ""


# ---- a pulse (cli._pulse; the always-on stop dial, 5 December 2026) -----------------------------------------------------
def test_a_pulse_times_each_path_for_three_minutes_once_and_says_what_it_leaves_out(capsys):
    assert cli.main(["aws", "plan", "--own-trigger", "--pulse", "--region", "eu-central-1", "--run", "r0123abcd"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(cli.PULSE_LINE) and "for 180 seconds after" in out


def test_a_pulse_takes_no_window_repeats_or_quick_of_its_own_and_no_gateway(capsys):
    for extra in (["--window", "20m"], ["--repeats", "3"], ["--quick"]):
        with pytest.raises(SystemExit):
            cli.main(["aws", "plan", "--inline-deny", "--pulse", "--region", "eu-central-1", *extra])
        assert cli.PULSE_ALONE in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["aws", "plan", "--pulse", "--via", "http://proxy.example:3128", "--region", "eu-central-1"])
    assert "15 minutes" in capsys.readouterr().err


# ---- a quick run (cli._quick; plan stage 3, 24 November 2026) -----------------------------------------------------------
def test_a_quick_plan_times_each_path_for_five_minutes_once_and_says_what_it_leaves_out(capsys):
    assert cli.main(["aws", "plan", "--own-trigger", "--quick", "--region", "eu-central-1", "--run", "r0123abcd"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(cli.QUICK_LINE) and "for 300 seconds after" in out


def test_a_quick_run_takes_no_window_or_repeats_of_its_own_and_no_gateway(capsys):
    for extra in (["--window", "20m"], ["--repeats", "3"]):
        with pytest.raises(SystemExit):
            cli.main(["aws", "plan", "--inline-deny", "--quick", "--region", "eu-central-1", *extra])
        assert cli.QUICK_ALONE in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["aws", "plan", "--quick", "--via", "http://proxy.example:3128", "--region", "eu-central-1"])
    assert "15 minutes" in capsys.readouterr().err
