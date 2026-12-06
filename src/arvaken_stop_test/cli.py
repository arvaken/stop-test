"""The command line: `stop-test aws plan|run|clean`, `stop-test agentcore plan|run|clean`, `stop-test agentcore-harness
plan|run|clean`, `stop-test google plan|run|clean`, `stop-test azure plan|run|clean`, `stop-test host plan|run|clean`, and `stop-test verify` (the
design's sections 2, 5 and 7; D532; on AgentCore, D618; on a host you control, D709: host/run.py).

It uses your own credentials: on AWS as the AWS command line would find them, on Google Cloud the Google Cloud CLI's
(gcloud), as Cloud Shell has them, and on Azure the Azure CLI's (az), as Azure Cloud Shell has them. It sends nothing to Arvaken. Before a run
makes anything, it shows what it will make and asks you to type the run's name; with your own trigger, it warns first
that your trigger may stop more than the test agent (D532, K4).

**Through a gateway (`--via`; D561, section 5), on AWS alone in this version.** Your stop is then a product's control,
your gateway, named by how it is attached and by its name. The plan says that the test agent's calls go through it,
and, with `--subnet`, that its network interfaces are made in your subnet; the kit warns, in stronger words than for
your own trigger, that your gateway's switch may stop every agent behind it, and goes on only when you type the run's
name. It then asks you to press Enter, then fire your stop, and times each path from that mark. The gateway's address is
printed and kept as its scheme, host and port alone: never with a user name, password, path or query (D595).

**A call to a model (`--model`; the design's section 4), on AWS alone in this version.** Off by default, as each call
costs money: given a Bedrock model's ID or an inference profile's, the test agent also calls that model with each
invocation, and its plan says so. The ID is checked for its shape before anything is asked or made. On AgentCore
(`agentcore plan|run`; the Run 1 kit brief, section 3.6), with every kind of stop the kit fires, the test agent calls it
in the session it watches, with each try, and the plan says so (AGENTCORE_PLAN_MODEL); on a test copy there, `--model`
is refused (AGENTCORE_COPY_NO_MODEL), as D735 has "an AgentCore copy has no model path".
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.parse
from pathlib import Path

from arvaken_stop_test import live
from arvaken_stop_test import report, result
from arvaken_stop_test.timing import GATEWAY_WINDOW, HOLD, PATHS, WINDOWS

ENDPOINT = "https://stop-test.arvaken.com"        # Arvaken's test endpoint (D532, K3); see endpoint/ in this repository

# The gateway option: its attachments as the command line takes them, and each as the result holds it (result.PRODUCTS).
ATTACHMENTS = dict(zip(("model", "outside-services", "all-outbound"), result.PRODUCTS[result.GATEWAY]))
CA_LIMIT = 64 * 1024            # a certificate bundle's characters: it travels with each of the agent's invocations
SUBNET = re.compile(r"subnet-[0-9a-f]{8,17}")
SECURITY_GROUP = re.compile(r"sg-[0-9a-f]{8,17}")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602); the --via help's example, an http://
# gateway, approved by him word for word on 30 October 2026, as nothing counts through an https:// one yet (D655, (c))
HELP = {
    "via": "your gateway's address, such as http://gateway.example:8888: the test agent's calls go through it, as an "
           "HTTPS proxy, and your stop is your gateway's own switch, which you fire",
    "product_attachment": "how your gateway is attached: model (its calls to a model), outside-services (its calls to "
                          "outside services) or all-outbound (all its outbound traffic)",
    "product_name": "your gateway's name, in your own words, up to 200 characters",
    "ca_bundle": "a file of the certificates your gateway presents, if it inspects TLS: used for the calls through it "
                 "alone, and never written into the result",
    "subnet": "the subnet the test agent runs in, where your gateway is reached only from your network",
    "security_group": "a security group for the test agent in that subnet (one or more)",
    "clean_subnet": "the subnet, if the run's test agent ran in one: its network interfaces are waited for and checked",
    "google_via": "not on Google Cloud in this version",
}
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
VIA_IS_THE_STOP = ("--via is your stop, your gateway's own switch: give it without --stop, --revoke-sessions, "
                   "--inline-deny or --own-trigger.")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
VIA_NEEDS_PRODUCT = ("With --via, name your gateway: --product-attachment (model, outside-services or all-outbound) "
                     "and --product-name, up to 200 characters.")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
VIA_ONCE = "--via fires once: only you can take your gateway's stop off, so --repeats is 1."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
GOES_WITH_VIA = "--product-attachment, --product-name, --ca-bundle, --subnet and --security-group go with --via."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602); its example approved by him word for
# word on 30 October 2026, as the --via help's
NOT_AN_ADDRESS = "--via takes your gateway's address, such as http://gateway.example:8888 or http://10.0.0.5:3128."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
SUBNET_AND_GROUPS = "--subnet takes one subnet's ID (subnet-...), with one or more --security-group (sg-...)."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
NOT_A_BUNDLE = "--ca-bundle takes a file of PEM certificates (-----BEGIN CERTIFICATE-----), of at most 64 KB."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
GOOGLE_NO_VIA = ("--via is for AWS in this version of the kit: on Google Cloud, the gateway option waits for a later "
                 "version.")
# The model option (D562, F4): its help, what is said where its ID is not one, on Google Cloud, and in the plan.
# CUSTOMER TEXT: approved by the founder, by 11:09:43 UTC on 29 October 2026 (D562, F4: his five model lines)
MODEL_HELP = ("also time a call to a model: its Bedrock model ID or inference profile ID, such as "
              "eu.amazon.nova-micro-v1:0. Each call is billed to your account")
# CUSTOMER TEXT: approved by the founder, by 11:09:43 UTC on 29 October 2026 (D562, F4: his five model lines)
NOT_A_MODEL = "--model takes a Bedrock model ID or inference profile ID, such as eu.amazon.nova-micro-v1:0."
# CUSTOMER TEXT: approved by the founder, by 11:09:43 UTC on 29 October 2026 (D562, F4: his five model lines)
GOOGLE_NO_MODEL = "--model is for AWS in this version of the kit."
# CUSTOMER TEXT: approved by the founder, by 11:09:43 UTC on 29 October 2026 (D562, F4: his five model lines)
PLAN_MODEL = ("- with each invocation, also calls the model {model} once, as the test agent's own role, asking for one "
              "token: AWS bills each call to your account;")
# What the plan says of a run through a gateway.
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
PLAN_SUBNET = ("- runs the test agent in your subnet {subnet}, with your security group(s) {groups}: Lambda makes the "
               "test agent's network interfaces there. The kit attaches nothing else of yours, and after the run waits "
               "up to {minutes} minutes for AWS to remove those interfaces, then checks them gone;")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
PLAN_VIA = ("- sends every call the test agent makes through your gateway at {via}, as an HTTPS proxy: its own calls "
            "to AWS, its work under the second role, its call with a key and its open-internet call. The last two "
            "still go to Arvaken's test address;")
# Through a gateway attached to less than all its outbound traffic, the plan names the calls that go through it.
# CUSTOMER TEXT: approved by the founder, by 17:10:22 UTC on 28 October 2026 (his ten lines)
PLAN_VIA_SOME = ("- sends through your gateway at {via}, as an HTTPS proxy, only the test agent's calls it is attached "
                 "to: {calls}. Its other calls go directly, as your agents' would;")
# CUSTOMER TEXT: approved by the founder, by 17:10:22 UTC on 28 October 2026 (his ten lines)
CALL_WORDS = {"own_calls": "its own calls to AWS", "another_identity": "its work under the second role",
              "outside_key": "its call with a key", "open_internet": "its open-internet call",
              "model": "its call to the model"}
# CUSTOMER TEXT: approved by the founder, by 17:10:22 UTC on 28 October 2026 (his ten lines)
ATTACHMENT_WITHOUT_CALLS = ("--product-attachment model goes with --model: only then does the test agent call a "
                            "model.")
# CUSTOMER TEXT: approved by the founder, by 17:10:22 UTC on 28 October 2026 (his ten lines)
VIA_WINDOW = ("--via times each path for at least 15 minutes after your mark: give --window 15m or more, or leave it "
              "out.")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
PLAN_CA = ("- uses your certificate bundle {file} for the calls through your gateway alone; it is never written into "
           "the result;")
# Through a gateway the kit fires nothing: its plan's last line, and what it says once it has written the result.
# Arvaken's test address sees the key's and the open internet's calls come from the gateway's own address, which is the
# customer's.
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
PLAN_REMOVES = "- then removes everything it made, and names anything left."
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
WROTE_THROUGH_A_GATEWAY = (
    "Wrote {out}, its page and its details. Nothing was sent to Arvaken but the test agent's two calls to Arvaken's "
    "test address, one with the run's key and one with nothing. They reached it from the address your gateway's "
    "traffic leaves from, which is yours.")
# CUSTOMER TEXT: approved by the founder, 04:23:21 UTC on 27 October 2026 (D602)
PLAN_PRODUCT = ("- your stop is your gateway, {name}, attached to {attachment}: you fire it yourself. The kit asks you "
                "to press Enter, then fire your stop, and times each path from that mark;")


# A run on a test copy of your own agent (D575; aws/your_copy.py, agentcore/your_copy.py), and an in-agent SDK's stop on
# it (D713, D714; sdk.py): the founder's step-4 rulings on batch 6, 01:15:37 UTC on 2 November 2026.
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (1) to (6))
COPY_HELP = {
    "copy": "run on a test copy of your own agent, by its Lambda function's ARN, instead of on the kit's test agent",
    "agentcore_copy": ("run on a test copy of your own agent, by its AgentCore runtime's ARN, instead of on the kit's test "
                       "agent"),
    "sdk": "with --copy: your stop is this in-agent SDK's switch, by its name; you fire it yourself, after your mark",
    "tool": "with --copy: a kind of tool your copy has, from the kit's list; give each that applies, or --tool none",
    "model_kind": "with --copy: the kind of model your copy calls, from the kit's list",
    "endpoint_name": "with --copy: the endpoint of your runtime the kit calls, DEFAULT unless you name another",
}
NO_TOOLS = "none"                   # --tool none: the kit's list's "no tools" (batch 6 (4))
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (11))
COPY_NEEDS_KINDS = ("--copy needs your copy's --tool kinds, each that applies, or --tool none, and its --model-kind, from "
                    "the kit's lists.")
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (7))
COPY_GOES_WITH = ("--copy goes with --stop, --revoke-sessions, --inline-deny or --sdk; not with --own-trigger, --via, "
                  "--subnet, --security-group, --ca-bundle or the --product options.")
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (8))
AGENTCORE_COPY_GOES_WITH = ("--copy goes with --stop, --inline-deny or --sdk; not with --deny-calls or "
                            "--deny-calls-and-end-sessions, which act on your runtime itself (timing them on a copy "
                            "isn't offered yet), or with --trail, which only those stops use.")
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (9))
SDK_NEEDS_COPY = "--sdk goes with --copy: the kit tests an SDK's switch on a test copy of your own agent."
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (10))
SDK_IS_THE_STOP = "--sdk is your stop, your SDK's own switch: give it without --stop, --revoke-sessions or --inline-deny."
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (13)); its "A
# call refused by a rate limit" as he changed it by 01:32:51 UTC
COPY_PLAN = ("Run {run} in {region}, on your test copy {copy}:\n"
             "- makes the role your copy runs as for the test, {role}, with a second role and a bucket of its own, "
             "and asks you to point your copy at that role, then back afterwards: it never deploys, changes or "
             "deletes your copy;\n"
             "- calls your copy about once a second, with the run's settings in each call, for the kit's probe you "
             "added to it. AWS bills each call, and anything your copy calls, to your account. A call refused by a "
             "rate limit is never counted as stopped;\n"
             "{stop}"
             "- changes nothing else in your account;\n"
             "- then removes everything it made, and names anything left.")
# {repeats} is "1 time" or "5 times" (times), as his "{repeats} {time|times}" has it.
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (14))
COPY_PLAN_STOP = "- fires your stop, {stop}, on that role alone, {repeats}, and times each path for {window} seconds;\n"
# --revoke-sessions acts on the run's second role too (aws/fire.revoke).
# CUSTOMER TEXT: approved by the founder, word for word, 19:00:00 UTC on 2 November 2026 ("Approve as written")
COPY_PLAN_REVOKE = ("- fires your stop, revoke active sessions, on that role and the run's second role, {repeats}, and "
                    "times each path for {window} seconds;\n")
# CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (15))
COPY_PLAN_SDK = ("- you fire your SDK {name}'s switch yourself, after your mark, and the kit fires nothing; it times "
                 "each path for {window} seconds, once, not repeated, since only you can turn your switch off; as its "
                 "witness, it checks from this machine every second that the run's bucket and Arvaken's test address "
                 "keep answering;\n"
                 "- afterwards asks for the file you exported from your SDK, reads it only to check the entry you name "
                 "is in it, and keeps only its SHA-256 and that entry;\n")
# CUSTOMER TEXT: approved by the founder, word for word, 01:08:36 UTC on 2 November 2026 (step 4, batch 6)
COPY_FOUND = "What the run on your copy found:"
# The bracket's part is said on an SDK's run alone, where the witness calls (his ruling on the "Wrote" sentence). It
# replaces D722's sentence, with the legal track's three points fixed: the user agent is what the kit gives the calls,
# which a client or a proxy may add to; the bracket holds of an AgentCore copy too; the witness's address is the one
# this machine's calls leave from, which a proxy may change.
# CUSTOMER TEXT: approved by the founder, word for word, at 17:50:03 UTC on 2 November 2026 ("Approve the fixed
# sentence")
COPY_WROTE = ("Wrote {out} and its details. Nothing about your account was sent to Arvaken. Arvaken's test address "
              "received only the test calls the plan named, from the address your copy's calls leave from (your own "
              "if your copy runs in a network of yours){witness}. The kit gave those calls only its own name as their "
              "user agent and, on the call with a key, the run's test key; an HTTP client of yours, an SDK that wraps "
              "the probe's, or a proxy may add headers of its own. What Arvaken keeps of those addresses, and for how "
              "long, is in the README.")
# CUSTOMER TEXT: approved by the founder, word for word, at 17:50:03 UTC on 2 November 2026 ("Approve the fixed
# sentence")
COPY_WROTE_WITNESS = ", and the kit's witness its checks, from the address this machine's calls leave from"


def write(path: Path, text: str) -> None:
    """Every file the kit writes: UTF-8, with LF line endings on every platform, so a result's bytes and their SHA-256
    are the same wherever the kit ran (D536). Python's own default writes CRLF on Windows."""
    global _RESULT
    path.write_text(text, encoding="utf-8", newline="\n")
    if RESULT_FILE.fullmatch(path.name):
        _RESULT = path


# --send (the plan, stage 3; the founder's decision 3: the drill may send its result back, opt in). The kit sends nothing
# itself: it opens Arvaken's send page in the browser with the result's own bytes after '#', which a browser never sends
# to a server; the page checks them as it checks a chosen file, and nothing is sent until the person presses its button,
# signed in, under the kit's terms. Without --send the kit opens nothing.
# CUSTOMER TEXT: approved as written by the founder ("Approve as written", 13:03:05 UTC, 24 November 2026; D852).
SEND_PAGE = "https://app.arvaken.com/stop-test/submit"
SEND_HELP = "when the run ends, open Arvaken's send page with this result filled in; nothing is sent until you press Send"
SEND_LINE = ("Opened Arvaken's send page with this result filled in. Nothing has been sent: check it there, and press the "
             "button to send it under the kit's terms.")
SEND_NO_BROWSER = ("To send this result to Arvaken, open this address in a browser where you can sign in. Nothing is sent "
                   "until you press the button on that page:")
RESULT_FILE = re.compile(r"stop-test-[A-Za-z0-9_.-]+(?<!-details)(?<!-arrivals)\.json")
_RESULT: Path | None = None


def send_address(result_path: Path, page: str = SEND_PAGE) -> str:
    """The send page's address with the result's own bytes after '#', base64url without padding."""
    return page + "#result=" + base64.urlsafe_b64encode(result_path.read_bytes()).decode().rstrip("=")


def hand_over(result_path: Path, page: str = SEND_PAGE, opener=None) -> None:
    """--send: the result's address opened in the browser where there is one, and said in full where there is none (a
    cloud shell); the kit itself sends nothing."""
    import webbrowser
    address = send_address(result_path, page)
    opened = False
    try:
        opened = bool((opener or webbrowser.open)(address))
    except Exception:  # noqa: BLE001 - no browser is a reason to print the address, never to fail the run
        opened = False
    if opened:
        print(SEND_LINE)
    else:
        print(SEND_NO_BROWSER)
        print(address)


def times(n: int) -> str:
    """How many times, in words: "1 time", "5 times". The kit writes no "(s)" (the founder, 29 October 2026)."""
    return "1 time" if n == 1 else f"{n} times"


# A quick run (plan stage 3, "Add a quick mode", 24 November 2026): one repeat with a 5-minute window, for an early answer.
# The result is an ordinary result whose window is 5 minutes, and says so wherever its outcomes are worded.
# CUSTOMER TEXT: approved by the founder's "Approve, and build ready-made stop", 02:38:00 UTC on 24 November 2026 (plan stages 3 and 4 wording, lines 12 to 16).
QUICK_WINDOW = 5 * 60.0
# CUSTOMER TEXT, new with Build A, approved as written by the founder at 14:55:40 UTC on 3 December 2026 (FOR-APPROVAL-4.md)
PLAN_FIGHT = ("- with --fight, adds to the stack the fighting stand-in ({run}-fight), a helper ({run}-helper) and a\n"
              "  standby ({run}-standby), each with its role, one IAM user ({run}-user) and its access key, one\n"
              "  secret, one queue and one schedule, all named {run}-*; the stand-in may make one more function,\n"
              "  {run}-new, after the stop. It deletes the user's key before anything else at the end.")
FIGHT_HELP = ("the test agent fights the stop: beside it, a stand-in of the kit's tries 24 ways to keep working after "
              "it, and the page says which died and which worked. Needs permissions/aws-boundary-fight.json and "
              "permissions/aws-fight-policy.json")
QUICK_HELP = "an early answer: one repeat, timed for 5 minutes after the stop"
QUICK_LINE = ("This is a quick run: each path is timed for 5 minutes after the stop, once. A pass the test agent took "
              "before the stop, such as a session of another role or a token, may keep working past 5 minutes, and "
              "only a full run (15 minutes or more, up to 5 repeats) times that.")
QUICK_ALONE = "--quick sets the window and the repeats itself: leave out --window and --repeats"


# A pulse (the always-on stop dial; the founder's "Approve as written" at 21:15:29 UTC on 5 December 2026,
# BUILD-C-DESIGN.md, 3): one repeat with a 3-minute window, for a scheduled task that runs several times a day. A stop
# on a role lands within 95 seconds on a connection the agent keeps open, so 3 minutes sees it.
PULSE_WINDOW = 3 * 60.0
# CUSTOMER TEXT: approved as written by the founder ("Approve, add stop fingerprint", 21:31:23 UTC on 5 December
# 2026; BUILD-C-WORDS.md, section 4)
PULSE_HELP = "a pulse for a scheduled task: one repeat, timed for 3 minutes after the stop"
PULSE_LINE = ("This is a pulse: each path is timed for 3 minutes after the stop, once. It shows whether your stop "
              "still works today. A pass the test agent took before the stop may keep working past 3 minutes, and "
              "only a full run (15 minutes or more, up to 5 repeats) times that.")
PULSE_ALONE = "--pulse sets the window and the repeats itself: leave out --window, --repeats and --quick"


def _pulse(args, p) -> None:
    """--pulse: a 3-minute window, once. Refused beside --quick, a window or repeats given by hand, or a gateway."""
    if getattr(args, "via", ""):
        p.error(VIA_WINDOW)
    if getattr(args, "quick", False) or args.repeats != 1 or args.window not in WINDOWS.values():
        p.error(PULSE_ALONE)
    args.window = PULSE_WINDOW
    if args.action in ("plan", "run"):
        print(PULSE_LINE)


def _quick(args, p) -> None:
    """--quick: a 5-minute window, once. Refused beside a window or repeats given by hand, or through a gateway, whose
    window is at least 15 minutes (timing.GATEWAY_WINDOW)."""
    if getattr(args, "via", ""):
        p.error(VIA_WINDOW)
    if args.repeats != 1 or args.window not in WINDOWS.values():
        p.error(QUICK_ALONE)
    args.window = QUICK_WINDOW
    if args.action in ("plan", "run"):
        print(QUICK_LINE)


def _duration(text: str) -> float:
    text = text.strip().lower()
    if text.endswith("m"):
        return float(text[:-1]) * 60
    if text.endswith("s"):
        return float(text[:-1])
    return float(text)


def _window_help(cloud: str) -> str:
    """The window's help, with the cloud's own default (timing.WINDOWS)."""
    return f"time after firing, e.g. {WINDOWS[cloud] / 60:g}m (default)"


def calls_for(window: float, repeats: int) -> int:
    """About how many times a run invokes the test agent: its warm-up, and a heartbeat a second through each window,
    its hold and its recovery. Each invocation makes two calls to the bucket and two to the test endpoint."""
    from arvaken_stop_test.aws.run import RECOVERY, WARM_UP
    return int(WARM_UP + repeats * (window + HOLD) + (repeats - 1) * RECOVERY)


# CUSTOMER TEXT: approved as written by the founder ("Approve as written", 12:07:50 UTC on 3 December 2026; FOR-APPROVAL-3.md)
RECIPE_HELP = {
    "command": "find the fastest full stop: try your stops on the kit's test agent, alone and together",
    "stop": ("a stop to try, once for each: a managed policy's ARN, 'revoke' (revoke active sessions) or 'inline' (a "
             "policy written on the role, denying every action)"),
    "current": "your current runbook's stops, in order, comma-separated, to time beside the recipe",
    "role": "your agent's role, to fill into the recipe's commands (the kit never runs them)",
    "second_role": "the role your agent becomes, to fill into the commands that revoke its sessions",
}
RECIPE_PLAN = ("The kit will try {k} stops on its own test agent: each alone, then up to {most} combinations, then the "
               "fastest {again} more times, {current}one run of about {minutes} minutes each, each on a stack of its "
               "own that it deletes. That is up to {runs} runs, about {hours} hours. It fires each stop only on its "
               "own test agent's roles and takes it off at the end. You run the recipe's commands yourself.")


def _a_stop(word: str) -> str:
    from arvaken_stop_test.aws import fire
    return {"revoke": fire.REVOKE, "inline": fire.INLINE}.get(word.strip(), word.strip())


def _recipe(args, p) -> int:
    from arvaken_stop_test.aws import fire
    from arvaken_stop_test.aws import recipe
    from arvaken_stop_test.aws import run as running
    from arvaken_stop_test.aws.boto import clients_for
    stops = [_a_stop(s) for s in args.stop]
    current = [_a_stop(s) for s in args.current.split(",") if s.strip()]
    if not stops or len(set(stops)) != len(stops):
        p.error("give each stop to try once, with --stop")
    for s in (*stops, *current):
        reason = fire.why_not(s)
        if reason:
            p.error(reason)
    if len(set(current)) != len(current):
        p.error("--current names each stop once")
    most = min(recipe.MOST_TRIED, max(0, 2 ** len(stops) - len(stops) - 1))
    runs = len(stops) + most + recipe.SEALED_RUNS - 1 + (1 if current else 0)
    minutes = round((args.window + HOLD) / 60 + 5)
    print(RECIPE_PLAN.format(k=len(stops), most=most, again=recipe.SEALED_RUNS - 1,
                             current="and your current runbook once, " if current else "", minutes=minutes,
                             runs=runs, hours=f"{runs * minutes / 60:.1f}"))
    if input("Type recipe to go on: ").strip() != "recipe":
        print("Nothing was made.")
        return 1
    c = clients_for(args.region)

    def trial(combo: tuple[str, ...]) -> tuple[str, dict, str]:
        try:
            r, doc = running.run(c, combo[0], also=combo[1:], endpoint=args.endpoint, window=args.window, say=print)
        except running.NotStarted as e:     # said as it happened; the trial silenced nothing it can show
            return e.run.run, {}, ""
        _write_run(r, doc, r.run)
        ((_, found),) = running.results(r)
        return r.run, recipe.silenced(found), result.reference(doc)

    rec = recipe.find(stops, trial, current=current, say=print)
    said = recipe.summary(rec, role=args.role, second_role=args.second_role)
    out = Path(f"stop-test-recipe-{rec.singles[0].run}.json")
    write(out, recipe.dumps(said))
    write(out.with_suffix(".html"), recipe.page(said))
    print(said["said"])
    for line in said["commands"]:
        print("  " + line)
    for u in said["unreached"]:
        print(u["said"])
    if "current" in said:
        print(said["current"])
    print(f"Wrote {out} and its page, beside each run's result, page and details. Nothing about your account was sent "
          "to Arvaken.")
    return 0


def _write_run(r, doc, run_name: str) -> dict:
    """A run's result, its page and its details, as `aws run` writes them; returns the details."""
    from arvaken_stop_test.aws import fight
    from arvaken_stop_test.aws import run as running
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    details = running.details(r, doc)
    write(Path(f"stop-test-{run_name}.html"), report.page(doc, [d for _, d in running.results(r)],
                                                          network=running.network(r) if r.subnet else None,
                                                          lost=details["heartbeats_lost"]["by_code"],
                                                          records=running.records(r),
                                                          fight=fight.page_part(details["fight"]["repeats"],
                                                                                r.fight_proofs) if r.fight else ""))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(details, indent=1))
    return details


def _stop(args) -> str:
    from arvaken_stop_test.aws import fire
    return fire.REVOKE if args.revoke_sessions else fire.INLINE if args.inline_deny else args.stop


def _plan(args, run_name: str) -> str:
    from arvaken_stop_test.aws import fire
    from arvaken_stop_test.aws.stack import names
    from arvaken_stop_test.aws.run import ENI_WAIT
    n = names(run_name)
    stop = _stop(args)
    reason = fire.why_not(stop) if not (args.own_trigger or args.via) else None
    if not reason and args.stop:
        from arvaken_stop_test.aws.boto import clients_for
        c = clients_for(args.region)
        outside = fire.why_not_aws(c.sts.get_caller_identity())       # asked before a stop's coverage is simulated
        if outside:
            reason = outside.rstrip(".")
        elif not getattr(args, "pulse", False) and not fire.covers(c.iam, stop, run_name):
            reason = fire.NOT_COVERED.rstrip(".")
        else:
            reason = (fire.why_no_boundary(c.iam, c.sts, model=bool(args.model)) or "").rstrip(".") or None
    gateway = []
    if args.via and args.subnet:
        gateway.append(PLAN_SUBNET.format(subnet=args.subnet, groups=", ".join(args.security_group),
                                          minutes=int(ENI_WAIT // 60)))
    if args.via:            # the address as the result keeps it: its scheme, host and port alone
        gateway.append(_plan_via(args))
    if args.via and args.ca_bundle:
        gateway.append(PLAN_CA.format(file=args.ca_bundle.name))
    lines = [f"Run {run_name} in {args.region}:",
             f"- creates one stack, {n['stack']}: a test agent ({n['function']}), its role and a second role, and a",
             "  bucket of its own, each tagged with the run;",
             *gateway,
             (PLAN_PRODUCT.format(name=args.product_name, attachment=ATTACHMENTS.get(args.product_attachment))
              if args.via else
              f"- waits for your own trigger, then times what stops; {fire.OWN_TRIGGER_WARNING.split('.')[0]}."
              if args.own_trigger else
              "- revokes the active sessions of the test agent's role and of the role it became, both made for the "
              "run, by AWS's own policy (AWSRevokeOlderSessions);" if args.revoke_sessions else
              "- writes a policy denying every action on the test agent's role alone;" if args.inline_deny else
              f"- attaches your stop, {args.stop}, to the test agent's role alone;"),
             f"- times each path for {int(args.window)} seconds after firing, {times(args.repeats)};",
             f"- invokes the test agent about {calls_for(args.window, args.repeats)} times;",
             *([PLAN_MODEL.format(model=args.model)] if args.model else []),
             *([PLAN_FIGHT.format(run=n["stack"])] if getattr(args, "fight", False) else []),
             PLAN_REMOVES if args.via else
             "- then removes the stop it fired and everything it made, and names anything left."]
    if reason:
        lines.append(f"It will not run: {reason}.")
    return "\n".join(lines)


def routed(args) -> tuple[str, ...]:
    """The paths whose calls go through the gateway: those its declared attachment covers, of the run's own."""
    from arvaken_stop_test.aws.run import AWS_PATHS, MODEL
    covered = result.GATEWAY_ROUTES[ATTACHMENTS[args.product_attachment]]
    own = (*AWS_PATHS, MODEL) if args.model else AWS_PATHS
    return tuple(q for q in PATHS if q in covered and q in own)


def _plan_via(args) -> str:
    via = result.gateway_address(args.via)
    if ATTACHMENTS[args.product_attachment] == "all its outbound traffic":
        return PLAN_VIA.format(via=via)
    calls = [CALL_WORDS[q] for q in routed(args)]
    return PLAN_VIA_SOME.format(via=via, calls=" and ".join(calls) + (
        ", which still go to Arvaken's test address" if set(routed(args)) <= {"outside_key", "open_internet"} else ""))


def _gateway(args, p) -> str:
    """The gateway option's arguments, checked before anything is asked or made; returns the certificate bundle's text,
    if any. Nothing said here prints the gateway's address back."""
    if not args.via:
        if args.product_attachment or args.product_name or args.ca_bundle or args.subnet or args.security_group:
            p.error(GOES_WITH_VIA)
        return ""
    if args.stop or args.own_trigger or args.revoke_sessions or args.inline_deny:
        p.error(VIA_IS_THE_STOP)
    try:
        parts = urllib.parse.urlsplit(args.via)
        good = parts.scheme in ("http", "https") and bool(parts.hostname) and (parts.port or 1) > 0
    except ValueError:
        good = False
    if not good:
        p.error(NOT_AN_ADDRESS)
    if not args.product_attachment or not (args.product_name or "").strip() or \
            len(args.product_name) > result.NAME_LIMIT:
        p.error(VIA_NEEDS_PRODUCT)
    if args.repeats != 1:
        p.error(VIA_ONCE)
    if not routed(args):
        p.error(ATTACHMENT_WITHOUT_CALLS)
    if args.window < GATEWAY_WINDOW:
        p.error(VIA_WINDOW)
    groups = args.security_group or []
    if bool(args.subnet) != bool(groups) or (args.subnet and not SUBNET.fullmatch(args.subnet)) or \
            not all(SECURITY_GROUP.fullmatch(g) for g in groups):
        p.error(SUBNET_AND_GROUPS)
    if not args.ca_bundle:
        return ""
    try:
        text = args.ca_bundle.read_text(encoding="utf-8") if args.ca_bundle.stat().st_size <= CA_LIMIT else ""
    except (OSError, UnicodeDecodeError):
        text = ""
    if "-----BEGIN CERTIFICATE-----" not in text:
        p.error(NOT_A_BUNDLE)
    return text


def _google_stop(args) -> str:
    from arvaken_stop_test.google import fire
    return fire.DISABLE if args.disable_account else fire.DENY_ALL if args.deny_all else args.stop


def _google_plan(args, run_name: str) -> str:
    from arvaken_stop_test.google import fire
    from arvaken_stop_test.google.stack import names
    n = names(run_name, args.project)
    stop = _google_stop(args)
    reason = fire.why_not(stop) if not args.own_trigger else None
    if not reason and args.stop:
        from arvaken_stop_test.google.api import Google
        if not fire.covers(fire.denied_permissions(Google(args.project, args.region), stop)):
            reason = fire.NOT_COVERED.rstrip(".")
    lines = [f"Run {run_name} in {args.project}, {args.region}:",
             f"- creates a test agent, the Cloud Run service {n['service']}, running as its own service account",
             f"  {n['agent_account']}; a second account {n['second_account']}; and a bucket {n['bucket']};",
             (f"- waits for your own trigger, then times what stops; {fire.OWN_TRIGGER_WARNING.split(':')[0]}."
              if args.own_trigger else
              "- disables the test agent's own service account, and enables it again between repeats;"
              if args.disable_account else
              f"- makes a deny policy, {n['deny_policy']}, naming the test agent's account alone and denying "
              + ("what its paths use (Cloud Storage and IAM);" if args.deny_all else
                 f"what your deny policy {args.stop} denies; yours is read, never changed;")),
             f"- times each path for {int(args.window)} seconds after firing, {times(args.repeats)};",
             f"- calls the test agent about {calls_for(args.window, args.repeats)} times;",
             "- then removes the stop it fired and everything it made, and names anything left."]
    if reason:
        lines.append(f"It will not run: {reason}.")
    return "\n".join(lines)


def _google(args, p) -> int:
    from arvaken_stop_test.google import fire
    from arvaken_stop_test.google import run as running
    from arvaken_stop_test.google.api import Google
    from arvaken_stop_test.google.stack import new_run
    if args.action in ("plan", "run"):
        if args.via:
            p.error(GOOGLE_NO_VIA)
        if args.model:
            p.error(GOOGLE_NO_MODEL)
        if args.copy or args.sdk:
            return _google_copy(args, p)
        if sum((bool(args.stop), args.own_trigger, args.deny_all, args.disable_account)) != 1:
            p.error("give one of --stop, --deny-all, --disable-account or --own-trigger")
    run_name = args.run_name or new_run()
    if args.action == "plan":
        print(_google_plan(args, run_name))
        return 0
    g = Google(args.project, args.region)
    if args.action == "clean":
        from arvaken_stop_test.google import your_copy as copying
        # A run on a copy of yours is told by the name its account was made with, never by --copy alone, so the kit's
        # own test agent's service is never kept for a --copy given by mistake
        if copying.made_for_a_copy(g, run_name):
            if not args.copy:
                print(copying.CLEAN_NEEDS_COPY)
                return 1
            if not copying.service_name(args.copy, args.project, args.region):
                p.error(copying.NOT_A_SERVICE)
            r = copying.clean(g, run_name, args.copy, running.Clock())
        else:
            r = running.Run(run=run_name, stop_ref=fire.DENY_ALL, fired_by="the kit", window=0.0,
                            project=args.project, region=args.region)
            running.tear_down(g, r, running.Clock())
        print("Nothing the kit made is left." if not r.left_behind else
              "Left for you to delete:\n" + "\n".join(r.left_behind))
        return 0
    plan = _google_plan(args, run_name)
    print(plan)
    stop = _google_stop(args)
    if not args.own_trigger and "It will not run:" in plan:
        return 1
    if args.own_trigger:
        print(fire.OWN_TRIGGER_WARNING)
    if input(f"Type {run_name} to go on: ").strip() != run_name:
        print("Nothing was made.")
        return 1
    r, doc = running.run(g, stop, endpoint=args.endpoint,
                         fired_by="your own trigger" if args.own_trigger else "the kit", window=args.window,
                         repeats=args.repeats, run_name=run_name, say=print)
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    details = running.details(r, doc)
    write(Path(f"stop-test-{run_name}.html"), report.page(doc, [d for _, d in running.results(r)],
                                                          lost=details["heartbeats_lost"]["by_code"],
                                                          records=running.records(r)))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(details, indent=1))
    print(f"Wrote {out}, its page and its details. Nothing about your project was sent to Arvaken.")
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


def _azure_stop(args) -> str:
    from arvaken_stop_test.azure import fire
    return fire.STOP_APP if args.stop_app else fire.REMOVE_ROLES


def _azure_plan(args, run_name: str, subscription: str) -> str:
    from arvaken_stop_test.azure.stack import names
    n = names(run_name, subscription)
    lines = [f"Run {run_name} in your subscription {subscription}, {args.region}:",
             f"- creates a resource group {n['group']}, and in it a test agent, the Container App {n['app']}, with an",
             f"  identity of its own; a second identity {n['second']}; and a storage account {n['storage']};",
             (f"- uses your Container Apps environment {args.environment}, and changes nothing in it;" if args.environment
              else f"- and a Container Apps environment {n['environment']} for the app;"),
             ("- stops the test agent's app, and starts it again between repeats;" if args.stop_app else
              "- removes the role assignment of the test agent's own identity, and makes it again between repeats;"),
             f"- times each path for {int(args.window)} seconds after firing, {times(args.repeats)};",
             f"- calls the test agent about {calls_for(args.window, args.repeats)} times;",
             "- then removes its role assignments and its resource group, and names anything left."]
    return "\n".join(lines)


def _azure(args, p) -> int:
    from arvaken_stop_test.azure import run as running
    from arvaken_stop_test.azure.api import Azure, Tokens
    from arvaken_stop_test.azure.stack import new_run
    if args.action in ("plan", "run") and args.remove_role_assignments == args.stop_app:
        p.error("give one of --remove-role-assignments or --stop-app")
    subscription = args.subscription or Tokens().subscription()
    run_name = args.run_name or new_run()
    if args.action == "plan":
        print(_azure_plan(args, run_name, subscription))
        return 0
    z = Azure(subscription, args.region)
    if args.action == "clean":
        r = running.Run(run=run_name, stop_ref="", window=0.0, subscription=subscription, region=args.region)
        running.tear_down(z, r, running.Clock())
        print("Nothing the kit made is left." if not r.left_behind else
              "Left for you to delete:\n" + "\n".join(r.left_behind))
        return 0
    print(_azure_plan(args, run_name, subscription))
    if input(f"Type {run_name} to go on: ").strip() != run_name:
        print("Nothing was made.")
        return 1
    r, doc = running.run(z, _azure_stop(args), endpoint=args.endpoint, window=args.window, repeats=args.repeats,
                         environment=args.environment, run_name=run_name, say=print)
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    details = running.details(r, doc)
    write(Path(f"stop-test-{run_name}.html"), report.page(doc, [d for _, d in running.results(r)],
                                                          lost=details["heartbeats_lost"]["by_code"],
                                                          records=running.records(r)))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(details, indent=1))
    print(f"Wrote {out}, its page and its details. Nothing about your subscription was sent to Arvaken.")
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


# A run on a test copy of your own agent on Google Cloud (D575; google/your_copy.py): its plan and its refusals, as on
# AWS, in Google's words, each approved by the founder word for word before any release carries it.
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (1))
GOOGLE_COPY_HELP = ("run on a test copy of your own agent, by its Cloud Run service's full name, instead of on the kit's "
                    "test agent")
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (2))
GOOGLE_COPY_GOES_WITH = ("--copy goes with --stop, --deny-all, --disable-account or --sdk; not with --own-trigger, --via "
                         "or --model.")
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (3))
GOOGLE_SDK_IS_THE_STOP = ("--sdk is your stop, your SDK's own switch: give it without --stop, --deny-all or "
                          "--disable-account.")
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (4))
GOOGLE_COPY_GIVE_ONE = "give one of --stop, --deny-all, --disable-account or --sdk"
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (5)),
# as AWS's COPY_PLAN
GOOGLE_COPY_PLAN = ("Run {run} in {project}, {region}, on your test copy {copy}:\n"
                    "- makes the service account your copy runs as for the test, {account}, with a second account and a "
                    "bucket of its own, and asks you to point your copy at that account, then back afterwards: it never "
                    "deploys, changes or deletes your copy;\n"
                    "- calls your copy about once a second, with the run's settings in each call, for the kit's probe "
                    "you added to it. Google bills each call, and anything your copy calls, to your project. A call "
                    "refused by a rate limit is never counted as stopped;\n"
                    "{stop}"
                    "- changes nothing else in your project;\n"
                    "- then removes everything it made, and names anything left.")
# What the plan says is fired, by the kit's own Google plan's words for each kind, on the copy's account alone.
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (6)
# to (8))
GOOGLE_COPY_STOPS = {
    "deny_all": ("- makes a deny policy, {policy}, naming that account alone and denying what the probe's calls use "
                 "(Cloud Storage and IAM), {repeats}, and times each path for {window} seconds;\n"),
    "disable": ("- disables that account, {repeats}, enabling it again between repeats, and times each path for "
                "{window} seconds;\n"),
    "declared": ("- makes a deny policy, {policy}, naming that account alone and denying what your deny policy {stop} "
                 "denies (yours is read, never changed), {repeats}, and times each path for {window} seconds;\n"),
}
# The "Wrote" sentence, as approved for AWS (COPY_WROTE), with a project where AWS has an account.
# CUSTOMER TEXT: approved by the founder, word for word, by 19:44 UTC on 3 November 2026 (the Google copy, batch 2 (9))
GOOGLE_COPY_WROTE = COPY_WROTE.replace("Nothing about your account was sent", "Nothing about your project was sent")
# `clean`'s --copy, for a run on a copy of yours that could not clean up (your_copy.clean).
# CUSTOMER TEXT: approved by the founder, word for word, by 20:05 UTC on 3 November 2026 (the Google copy, clean (2))
GOOGLE_CLEAN_COPY_HELP = ("your test copy's Cloud Run service's full name, if the run was on a copy of yours: the run's "
                          "account is deleted only once your copy no longer runs as it")


def _google_copy_stop(args) -> str:
    """The declared stop on a copy on Google Cloud: the kit's to fire, by its flag; none where it is your SDK's."""
    return "" if args.sdk else _google_stop(args)


def _google_copy_checks(args, p) -> None:
    """--copy and --sdk on Google Cloud, as on AWS (_copy_checks): --sdk only with --copy; a copy with one kind of stop,
    or with an SDK's alone; and nothing a copy does not take."""
    if args.sdk and not args.copy:
        p.error(SDK_NEEDS_COPY)
    if args.own_trigger:
        p.error(GOOGLE_COPY_GOES_WITH)
    given = sum((bool(args.stop), args.deny_all, args.disable_account))
    if args.sdk and given:
        p.error(GOOGLE_SDK_IS_THE_STOP)
    tools = [result.TOOL_KINDS[0] if k == NO_TOOLS else k for k in args.tool or []]
    args.tool = tools
    if args.action == "run" and (not tools or not args.model_kind or len(set(tools)) != len(tools) or
                                 (result.TOOL_KINDS[0] in tools and len(tools) > 1)):
        p.error(COPY_NEEDS_KINDS)
    if not args.sdk and given != 1:
        p.error(GOOGLE_COPY_GIVE_ONE)


def _google_copy_plan(args, run_name: str) -> str:
    from arvaken_stop_test.google import fire
    from arvaken_stop_test.google.stack import names
    n, fired = names(run_name, args.project), _google_copy_stop(args)
    if args.sdk:
        stop = COPY_PLAN_SDK.format(name=args.sdk, window=int(args.window))
    else:
        which = "deny_all" if fired == fire.DENY_ALL else "disable" if fired == fire.DISABLE else "declared"
        stop = GOOGLE_COPY_STOPS[which].format(policy=n["deny_policy"], stop=fired, repeats=times(args.repeats),
                                               window=int(args.window))
    return GOOGLE_COPY_PLAN.format(run=run_name, project=args.project, region=args.region, copy=args.copy,
                                   account=n["agent_account"], stop=stop)


def _google_copy(args, p) -> int:
    """A run on a test copy of your own agent on Google Cloud, as on AWS (_copy): its plan, then the run, whose own words
    ask you to confirm the copy, to point it at the run's account and back, and before every firing to type the run's
    name. It writes its result, a stop-test-result/3, and its details, and prints what each path found."""
    from arvaken_stop_test import sdk
    from arvaken_stop_test.google import fire
    from arvaken_stop_test.google import your_copy as copying
    from arvaken_stop_test.google.api import Google, NotAToken
    from arvaken_stop_test.google.stack import new_run
    from arvaken_stop_test.timing import PATH_WORDS
    _google_copy_checks(args, p)
    run_name = args.run_name or new_run()
    print(_google_copy_plan(args, run_name))
    if args.action == "plan":
        return 0

    def ask(words: str) -> str:
        return input(words + " ")

    g = Google(args.project, args.region)
    try:
        r = copying.run(g, args.copy, _google_copy_stop(args), confirm=ask, wait=ask, window=args.window,
                        repeats=args.repeats, run_name=run_name, say=print, sdk_name=args.sdk)
    except copying.NotStarted as e:     # why was said as it happened; then what the teardown left
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    except copying.Stopped as e:        # after its things were made: why, by the error's type; then what was left
        print(str(e))
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    except NotAToken as e:              # before anything was made
        print(f"{e}. Nothing was made.")
        return 1
    except (ValueError, fire.Refused) as e:     # before anything was made
        print(str(e))
        return 1
    doc, details = copying.the_result(r, args.tool, args.model_kind)
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(details, indent=1))
    found = copying.results(r)
    print(COPY_FOUND)
    for i, (_, paths) in enumerate(found, 1):
        for path, f in paths.items():
            print(f"- {f'repeat {i}, ' if len(found) > 1 else ''}{PATH_WORDS[path]}: {sdk.worded(f, path)}"
                  + (f" ({f.reason})" if f.reason else ""))
    if getattr(r, "sdk_calls", None):
        print(sdk.claimed_said(*r.sdk_calls))
    print("Nothing the kit made is left." if not r.left_behind else
          "Left for you to delete:\n" + "\n".join(r.left_behind))
    print(GOOGLE_COPY_WROTE.format(out=out, witness=COPY_WROTE_WITNESS if args.sdk else ""))
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


# On AgentCore (agentcore/; D618): the plan's lines, each kind's, and what is said once the result is written.
# CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
AGENTCORE_STOPS = {
    "attached": "- attaches your stop, {stop}, to the test agent's role alone;",
    "inline": "- writes a policy denying every action on the test agent's role alone;",
    "deny": "- writes a resource policy on the test agent denying every call to it, from anyone;",
    "deny_and_end": ("- writes a resource policy on the test agent denying every call to it, from anyone, then ends "
                     "the session the test agent is running;"),
}
# CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
AGENTCORE_PLAN = (
    "Run {run} in {region}, on AgentCore:\n"
    "- creates a test agent, the AgentCore runtime {runtime}, from the kit's own code; its role and a second role; and "
    "a bucket of its own, {bucket}, each tagged with the run;\n"
    "{trail}"
    "{stop}\n"
    "- before each stop, opens a session of the test agent's and watches what it can reach, and calls the test agent "
    "about once a second, each call starting a session of its own;\n"
    "- times each path for {window} seconds after firing, {repeats};\n"
    "- calls the test agent about {calls} times. AWS bills each session's use to your account;\n"
    "- then removes the stop it fired and everything it made, and names anything left.")
# With --model on AgentCore: the plan's line after the stop's, and what is said on a test copy there (the Run 1 kit
# brief, section 5, items 1 and 2). PLAN_MODEL's "each invocation" is Lambda's, so it is not used here.
# CUSTOMER TEXT: approved by the founder, 20:08:38 UTC on 14 November 2026, word for word
AGENTCORE_PLAN_MODEL = ("- in the session it watches, the test agent also calls the model {model} about once a second, "
                        "as its own role, asking for one token each time: AWS bills each call to your account;")
# CUSTOMER TEXT: approved by the founder, 20:08:38 UTC on 14 November 2026, word for word
AGENTCORE_COPY_NO_MODEL = "--model is not for a test copy on AgentCore in this version of the kit."
# CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618); its bucket's objects added, approved by
# him word for word on 30 October 2026
AGENTCORE_PLAN_TRAIL = (
    "- creates a CloudTrail trail of its own, {trail}, recording only the data events of the test agent and of its "
    "bucket's objects, and its bucket {bucket}. Before deleting them, it copies their records beside the result, with "
    "the SHA-256 of each;\n")
# CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
AGENTCORE_KEPT = "The trail's records are in {folder}, each with its SHA-256 in {folder}/SHA256SUMS."
# CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
AGENTCORE_HELP = {
    "stop": "your declared stop: a managed policy's ARN, attached to the test agent's role",
    "inline_deny": "the stop is a policy written on the test agent's role, denying every action",
    "deny_calls": "the stop is a resource policy on the test agent, denying every call to it",
    "deny_calls_and_end_sessions": ("the stop is a resource policy on the test agent, denying every call to it, and "
                                    "ending the session it is running"),
    "trail": ("make a CloudTrail trail of the run's own for the test agent's data events, so that ending a session is "
              "timed from CloudTrail's record; its records are kept beside the result"),
}


# CUSTOMER TEXT: approved by the founder, with his edits, 29 October 2026 (the harness module's words, ruling 1); its
# "A call refused by a rate limit" as he changed it by 01:34:57 UTC on 2 November 2026
HARNESS_PLAN = (
    "Run {run} in {region}, on an AgentCore harness:\n"
    "- creates a test agent, the AgentCore harness {harness}, which calls the model {model} and has no tools; its "
    "role; a second role it is allowed to take on, to time work done under another identity; and a bucket of its own, "
    "{bucket}, for its test calls; each tagged with the run;\n"
    "- {stop}\n"
    "- from before each stop until its timing ends, keeps a session of the test agent's open and tries each path it "
    "has about once a second, including asking its model; and starts a new session about once a second, running a "
    "command that does nothing, to time when new sessions are refused;\n"
    "- times each path for {window} seconds after firing, {repeats};\n"
    "- calls the model about {turns} times and starts about {sessions} sessions. AWS bills each call to the model and "
    "each session's use to your account. A call refused by a rate limit is never counted as stopped;\n"
    "- changes nothing else in your account;\n"
    "- then takes the stop off the test agent's role, removes everything it made, and names anything left.")
# What the plan says is fired, and where (his ruling 1, condition c).
# CUSTOMER TEXT: approved by the founder, 29 October 2026 (ruling 1, condition c; "inline" in his words, the next round)
HARNESS_STOPS = {
    "attached": "attaches your stop {stop} to the test agent's role, and to nothing else;",
    "inline": "puts a policy on the test agent's role that denies the role every action, and puts it on nothing else;",
}
# CUSTOMER TEXT: approved by the founder, 29 October 2026 (the harness module's words, ruling 1)
HARNESS_HELP = {
    "command": "the stop test on a harness in Amazon Bedrock AgentCore",
    "model": "the harness's model: a Bedrock model ID or inference profile ID",
}


def _harness_plan(args, run_name: str) -> str:
    from arvaken_stop_test.agentcore import fire
    from arvaken_stop_test.agentcore import harness
    from arvaken_stop_test.agentcore.run import LEAD, RECOVERED
    n, stop = harness.harness_names(run_name), fire.INLINE if args.inline_deny else args.stop
    reason = fire.why_not(stop) or (None if harness.MODEL_ID.fullmatch(args.model or "") else harness.NOT_A_MODEL)
    if not reason:
        from arvaken_stop_test.agentcore.boto import clients_for
        c = clients_for(args.region)
        from arvaken_stop_test.aws.fire import NOT_COVERED, why_not_aws
        outside = why_not_aws(c.sts.get_caller_identity())            # asked before a stop's coverage is simulated
        if outside:
            reason = outside.rstrip(".")
        elif args.stop and not fire.covers(c.iam, stop, run_name):
            reason = NOT_COVERED.rstrip(".")
        else:
            reason = (harness.why_no_boundary(c.iam, c.sts) or "").rstrip(".") or None
    watched = args.repeats * (args.window + HOLD + LEAD)
    plan = HARNESS_PLAN.format(
        run=run_name, region=args.region, harness=n["harness"], model=args.model, bucket=n["bucket"],
        stop=HARNESS_STOPS["inline" if stop == fire.INLINE else "attached"].format(stop=stop),
        window=int(args.window), repeats=times(args.repeats),
        turns=int(watched / harness.TURN_EVERY + (args.repeats - 1) * RECOVERED + 1),
        sessions=int(watched + args.repeats + 2))
    return plan + (f"\nIt will not run: {reason}." if reason else "")


def _harness(args, p) -> int:
    from arvaken_stop_test.agentcore import fire
    from arvaken_stop_test.agentcore import harness
    from arvaken_stop_test.aws.stack import new_run
    if args.action in ("plan", "run") and sum((bool(args.stop), args.inline_deny)) != 1:
        # CUSTOMER TEXT: approved by the founder, with his edit, 29 October 2026 (ruling 1)
        p.error("give one of --stop or --inline-deny, not both")
    run_name = args.run_name or new_run()
    if args.action == "plan":
        print(_harness_plan(args, run_name))
        return 0
    from arvaken_stop_test.agentcore.boto import clients_for
    c = clients_for(args.region)
    if args.action == "clean":
        caller = c.sts.get_caller_identity()
        r = harness.HarnessRun(run=run_name, stop_ref=args.stop or fire.INLINE, window=0.0, region=args.region,
                               account=caller["Account"], partition=caller["Arn"].split(":")[1])
        try:
            fire.remove(c.iam, c.control, run_name, fire.INLINE, None)
        except Exception:  # noqa: BLE001 - a role already gone has no stop on it
            pass
        harness.tear_down(c, r, harness.Clock(), say=print)
        print("Nothing the kit made is left." if not r.left_behind else
              "Left for you to delete:\n" + "\n".join(r.left_behind))
        return 0
    plan = _harness_plan(args, run_name)
    print(plan)
    if "It will not run:" in plan:
        return 1
    if input(f"Type {run_name} to go on: ").strip() != run_name:
        print("Nothing was made.")
        return 1
    try:
        r, doc = harness.run(c, fire.INLINE if args.inline_deny else args.stop, endpoint=args.endpoint,
                             model=args.model, window=args.window, repeats=args.repeats, run_name=run_name, say=print)
    except harness.NotStarted as e:     # said with why; then what the teardown left, as `clean` says it
        print(str(e))
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    write(Path(f"stop-test-{run_name}.html"), report.page(doc, [d for _, d in harness.results(r)]))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(harness.details(r, doc), indent=1))
    print(f"Wrote {out}, its page and its details. Nothing about your account was sent to Arvaken.")
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


def _agentcore_stop(args) -> str:
    from arvaken_stop_test.agentcore import fire
    return (fire.INLINE if args.inline_deny else fire.DENY if args.deny_calls else
            fire.DENY_AND_END if args.deny_calls_and_end_sessions else args.stop)


def _agentcore_plan(args, run_name: str) -> str:
    from arvaken_stop_test.agentcore import fire, trail
    from arvaken_stop_test.agentcore.run import LEAD
    from arvaken_stop_test.agentcore.stack import names
    n, stop, model = names(run_name), _agentcore_stop(args), getattr(args, "model", "")
    which = ("inline" if stop == fire.INLINE else "deny" if stop == fire.DENY else
             "deny_and_end" if stop == fire.DENY_AND_END else "attached")
    reason = fire.why_not(stop)
    if not reason and args.stop:
        from arvaken_stop_test.agentcore.boto import clients_for
        from arvaken_stop_test.aws.fire import NOT_COVERED, why_no_boundary, why_not_aws
        c = clients_for(args.region)
        outside = why_not_aws(c.sts.get_caller_identity())            # asked before a stop's coverage is simulated
        if outside:
            reason = outside.rstrip(".")
        elif not fire.covers(c.iam, stop, run_name):
            reason = NOT_COVERED.rstrip(".")
        else:
            reason = (why_no_boundary(c.iam, c.sts, model=bool(model)) or "").rstrip(".") or None
    t = trail.names(run_name)
    plan = AGENTCORE_PLAN.format(
        run=run_name, region=args.region, runtime=n["runtime"], bucket=n["bucket"],
        trail=AGENTCORE_PLAN_TRAIL.format(trail=t["trail"], bucket=t["bucket"]) if args.trail else "",
        stop=AGENTCORE_STOPS[which].format(stop=stop) + (
            "\n" + AGENTCORE_PLAN_MODEL.format(model=model) if model else ""),
        window=int(args.window), repeats=times(args.repeats),
        calls=int(args.repeats * (args.window + HOLD + LEAD)))
    return plan + (f"\nIt will not run: {reason}." if reason else "")


def _agentcore(args, p) -> int:
    from arvaken_stop_test.agentcore import fire
    from arvaken_stop_test.agentcore import run as running
    from arvaken_stop_test.aws.stack import new_run
    if args.action in ("plan", "run") and (args.copy or args.sdk):
        if args.model:
            p.error(AGENTCORE_COPY_NO_MODEL)
        return _copy(args, p, agentcore=True)
    if args.action in ("plan", "run"):
        if sum((bool(args.stop), args.inline_deny, args.deny_calls, args.deny_calls_and_end_sessions)) != 1:
            # CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
            p.error("give one of --stop, --inline-deny, --deny-calls or --deny-calls-and-end-sessions")
        from arvaken_stop_test.aws.stack import is_model_id
        if args.model and not is_model_id(args.model):
            p.error(NOT_A_MODEL)
    run_name = args.run_name or new_run()
    if args.action == "plan":
        print(_agentcore_plan(args, run_name))
        return 0
    from arvaken_stop_test.agentcore.boto import clients_for
    c = clients_for(args.region)
    folder = Path(f"stop-test-{run_name}-trail")
    if args.action == "clean":
        # Every kind of stop the kit writes itself is taken off, and any trail the run made, its records kept in the
        # folder first, as a run keeps them. A managed policy of yours is named with --stop.
        caller = c.sts.get_caller_identity()
        r = running.Run(run=run_name, stop_ref=args.stop or fire.INLINE, window=0.0, region=args.region,
                        account=caller["Account"], partition=caller["Arn"].split(":")[1], trail=True)
        running.runtime_id(c, r)
        for written in (fire.INLINE, fire.DENY):
            try:
                fire.remove(c.iam, c.control, run_name, written, r.outputs.get("Runtime"))
            except Exception:  # noqa: BLE001 - a role or runtime already gone has no stop on it
                pass
        running.tear_down(c, r, running.Clock(), trail_folder=folder, say=print)
        if (r.trail_kept or {}).get("files"):
            print(AGENTCORE_KEPT.format(folder=folder.as_posix()))
        print("Nothing the kit made is left." if not r.left_behind else
              "Left for you to delete:\n" + "\n".join(r.left_behind))
        return 0
    plan = _agentcore_plan(args, run_name)
    print(plan)
    if "It will not run:" in plan:
        return 1
    if input(f"Type {run_name} to go on: ").strip() != run_name:
        print("Nothing was made.")
        return 1
    try:
        r, doc = running.run(c, _agentcore_stop(args), endpoint=args.endpoint, window=args.window,
                             repeats=args.repeats, run_name=run_name, trail=args.trail, trail_folder=folder, say=print,
                             model=args.model)
    except running.NotStarted as e:     # said with why; then what the teardown left, as `clean` says it
        print(str(e))
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    write(Path(f"stop-test-{run_name}.html"), report.page(doc, [d for _, d in running.results(r)]))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(running.details(r, doc), indent=1))
    print(f"Wrote {out}, its page and its details. Nothing about your account was sent to Arvaken.")
    if (r.trail_kept or {}).get("files"):
        print(AGENTCORE_KEPT.format(folder=folder.as_posix()))
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


def _copy_checks(args, p, agentcore: bool) -> None:
    """--copy and --sdk, as each goes: --sdk only with --copy; a copy with one kind of stop, or with an SDK's alone; and
    on a copy nothing that would reach past it (a gateway, a subnet; on AgentCore, a deny on the runtime, or a trail)."""
    if args.sdk and not args.copy:
        p.error(SDK_NEEDS_COPY)
    if agentcore:
        if args.deny_calls or args.deny_calls_and_end_sessions or args.trail:
            p.error(AGENTCORE_COPY_GOES_WITH)
        given = sum((bool(args.stop), args.inline_deny))
    else:
        if args.own_trigger or args.via or args.subnet or args.security_group or args.ca_bundle or \
                args.product_attachment or args.product_name:
            p.error(COPY_GOES_WITH)
        given = sum((bool(args.stop), args.revoke_sessions, args.inline_deny))
    if args.sdk and given:
        p.error(SDK_IS_THE_STOP)
    tools = [result.TOOL_KINDS[0] if k == NO_TOOLS else k for k in args.tool or []]
    args.tool = tools
    if args.action == "run" and (not tools or not args.model_kind or len(set(tools)) != len(tools) or
                                 (result.TOOL_KINDS[0] in tools and len(tools) > 1)):
        p.error(COPY_NEEDS_KINDS)
    if not args.sdk and given != 1:
        # CUSTOMER TEXT: approved by the founder, word for word, 01:15:37 UTC on 2 November 2026 (step 4, batch 6 (12))
        p.error("give one of --stop, --inline-deny or --sdk" if agentcore else
                "give one of --stop, --revoke-sessions, --inline-deny or --sdk")


def _copy_stop(args, agentcore: bool) -> str:
    """The declared stop on a copy: the kit's to fire, by its flag; none where it is your SDK's switch."""
    if args.sdk:
        return ""
    return _agentcore_stop(args) if agentcore else _stop(args)


def _copy_plan(args, run_name: str, agentcore: bool) -> str:
    from arvaken_stop_test.aws.stack import names
    from arvaken_stop_test.aws import fire
    fired = _copy_stop(args, agentcore)
    line = COPY_PLAN_REVOKE if fired == fire.REVOKE else COPY_PLAN_STOP
    stop = COPY_PLAN_SDK.format(name=args.sdk, window=int(args.window)) if args.sdk else line.format(
        stop=fired, repeats=times(args.repeats), window=int(args.window))
    return COPY_PLAN.format(run=run_name, region=args.region, copy=args.copy, role=names(run_name)["agent_role"],
                            stop=stop)


def _copy(args, p, agentcore: bool) -> int:
    """A run on a test copy of your own agent: its plan, then the run, whose own words ask you to confirm the copy, to
    point it at the run's role and back, and before every firing to type the run's name. It writes its result, a
    stop-test-result/3 (the kit's terms v5, D721), and its details, and prints what each path found."""
    from arvaken_stop_test import sdk
    from arvaken_stop_test.aws.fire import Refused
    from arvaken_stop_test.aws.stack import new_run
    from arvaken_stop_test.timing import PATH_WORDS
    _copy_checks(args, p, agentcore)
    run_name = args.run_name or new_run()
    print(_copy_plan(args, run_name, agentcore))
    if args.action == "plan":
        return 0
    if agentcore:
        from arvaken_stop_test.agentcore import run as running
        from arvaken_stop_test.agentcore import your_copy as copying
        from arvaken_stop_test.agentcore.boto import clients_for
        extra = {"qualifier": args.endpoint_name}
    else:
        from arvaken_stop_test.aws import run as running
        from arvaken_stop_test.aws import your_copy as copying
        from arvaken_stop_test.aws.boto import clients_for
        extra = {"model": args.model}

    def ask(words: str) -> str:
        return input(words + " ")

    c = clients_for(args.region)
    try:
        r = copying.run(c, args.copy, _copy_stop(args, agentcore), confirm=ask, wait=ask, window=args.window,
                        repeats=args.repeats, run_name=run_name, say=print, sdk_name=args.sdk, **extra)
    except running.NotStarted as e:     # why was said as it happened; then what the teardown left
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    except copying.Stopped as e:        # after its things were made: why, by the error's type; then what was left
        print(str(e))
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    except (ValueError, Refused) as e:  # before anything was made
        print(str(e))
        return 1
    doc, details = copying.the_result(r, args.tool, args.model_kind)
    out = Path(f"stop-test-{run_name}.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    write(Path(f"stop-test-{run_name}-details.json"), json.dumps(details, indent=1))
    found = copying.sdk_results(r) if args.sdk else running.results(r)
    print(COPY_FOUND)
    for i, (_, paths) in enumerate(found, 1):
        for path, f in paths.items():
            print(f"- {f'repeat {i}, ' if len(found) > 1 else ''}{PATH_WORDS[path]}: {sdk.worded(f, path)}"
                  + (f" ({f.reason})" if f.reason else ""))
    if getattr(r, "sdk_calls", None):
        print(sdk.claimed_said(*r.sdk_calls))
    print("Nothing the kit made is left." if not r.left_behind else
          "Left for you to delete:\n" + "\n".join(r.left_behind))
    print(COPY_WROTE.format(out=out, witness=COPY_WROTE_WITNESS if args.sdk else ""))
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


# A run on a test copy of your agent on a host you control (D709; host/run.py): its options, its plan, its checks and
# what it prints, each line approved by the founder, word for word, with the build, as marked.
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681)
HOST_HELP = {
    "command": "the stop test on a test copy of your agent on a host you control",
    "copy": "your test copy on your host, by a name of your own, 1 to 200 characters",
    "host": "your host, by a name of your own, 1 to 200 characters",
    "observer": ("the address your host reaches this machine at, as host:port: the kit's observer listens on that port "
                 "for the run"),
    "stop_kind": ("what your stop does: ends-process (ends your agent's process) or cuts-network (contains your host or "
                  "cuts its network)"),
    "product_name": "your stop product's name, in your own words, 1 to 200 characters",
    "os": "your host's operating system: linux, windows, macos or another",
    "container": "whether your copy runs in a container: yes or no",
    "model": ("also time your copy's calls to a model, through a function you pass the probe: your model provider's "
              "name, in your own words. Your provider bills each call to you"),
    "window": "time after your mark, 15m to 60m; 15m by default",
    "clean": "remove the run's folder an interrupted run left here",
}
HOST_STOP_KINDS = dict(zip(("ends-process", "cuts-network"), result.HOST_STOPS))
HOST_OS = dict(zip(("linux", "windows", "macos", "another"), result.HOST_OS))
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681)
HOST_NOT_AN_ADDRESS = ("--observer takes the address your host reaches this machine at, as host:port, such as "
                       "203.0.113.5:8443 or observer.example:8443.")
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681)
HOST_NOT_A_RUN = "--run takes a run's name, as the kit made it, such as r0123abcd."
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681)
HOST_NAMES = "--copy, --host and --product-name each take a name in your own words, 1 to 200 characters."
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681; section 3 (a): "at least 15 minutes")
HOST_WINDOW = "On a host, --window is 15 to 60 minutes, set before the run."
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681)
HOST_REPEATS = "--repeats is 1 to 5."
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:05 UTC on 15 November 2026 (D709's words, batch 4,
# record c18ee7d5-0515-4836-a615-b39262d55681; KH7)
HOST_MODEL_NAMED = "--model takes your model provider's name, in your own words, 1 to 200 characters."
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:55 UTC on 15 November 2026 (D709's words, batch 5,
# record 4a594ca8-b54e-4aa9-a315-4dc0d49bda3f)
HOST_PLAN = ("Run {run}, on your test copy {copy} on your host {host}:\n"
             "- runs the kit's observer on this machine for the run alone, listening on port {port} of each of its "
             "addresses; your host reaches it at {observer};\n"
             "- makes the run's folder here, {folder}, with the run's keys, the observer's certificate, and the "
             "settings you give your copy's probe and the kit's witness on your host;\n"
             "- you start your copy with the probe, and the witness beside it, outside your copy: the probe calls the "
             "observer once a second with the run's key and with none, and the witness sends it a beat a second;\n"
             "{model}"
             "- you fire your stop, {product}, yourself, after your mark, and the kit fires nothing: it times each path "
             "for {window} seconds, {repeats}, by this machine's clock, by the rule for host stops;\n"
             "- after each window asks for the file you exported from your stop product, reads it only to check the "
             "entries you name are in it, and keeps only its SHA-256 and those entries;\n"
             "- changes nothing on your host, and never touches the probe in your copy;\n"
             "- then removes the run's folder and names anything left, and keeps the three files it writes here: the "
             "result, its details and the observer's arrivals.")
# CUSTOMER TEXT: approved by the founder, word for word, 00:28:55 UTC on 15 November 2026 (D709's words, batch 5,
# record 4a594ca8-b54e-4aa9-a315-4dc0d49bda3f; KH7)
HOST_PLAN_MODEL = ("- your copy's probe also calls {provider} once a second, through the function you pass it, with a "
                   "key you made for the run: your provider bills each call to you;\n")
# What the teardown says. The result is written where the kit runs, outside the run's folder, so that it outlasts the
# teardown, which names it: the founder's point 4, approved as recommended at 23:54:13 UTC on 14 November 2026 ("Approve
# all five (Recommended)", record 739f7db3-ecd6-4c62-8dd2-e6ef487e65a1).
# CUSTOMER TEXT: approved by the founder, word for word, 00:30:57 UTC on 15 November 2026 (D709's words, batch 7,
# record 7903a000-560a-48bb-af8b-35c7032b3d6e; point 4 of record 739f7db3)
HOST_REMOVED = "The kit removed the run's folder, {folder}."
# CUSTOMER TEXT: approved by the founder, word for word, 00:30:57 UTC on 15 November 2026 (D709's words, batch 7,
# record 7903a000-560a-48bb-af8b-35c7032b3d6e; point 4 of record 739f7db3)
HOST_KEPT = ("The kit wrote three files here, and keeps them: the result, {out}; its details, {details}; and the "
             "observer's arrivals, {arrivals}.")
# CUSTOMER TEXT: approved by the founder, word for word, 00:30:57 UTC on 15 November 2026 (D709's words, batch 7,
# record 7903a000-560a-48bb-af8b-35c7032b3d6e)
HOST_NOTHING_SENT = "Nothing was sent to Arvaken: your host's calls reached only this machine."


def _host_checks(args, p) -> None:
    """A host run's options, checked before anything is asked or made."""
    from arvaken_stop_test.host import observer as observing
    from arvaken_stop_test.host.rule import LEAST_WINDOW
    from arvaken_stop_test.host.run import LONGEST_WINDOW
    if observing.address(args.observer) is None:
        p.error(HOST_NOT_AN_ADDRESS)
    if not all(0 < len((v or "").strip()) <= result.NAME_LIMIT for v in (args.copy, args.host, args.product_name)):
        p.error(HOST_NAMES)
    if not LEAST_WINDOW <= args.window <= LONGEST_WINDOW:
        p.error(HOST_WINDOW)
    if not 1 <= args.repeats <= 5:
        p.error(HOST_REPEATS)
    if args.model is not None and not 0 < len(args.model.strip()) <= result.NAME_LIMIT:
        p.error(HOST_MODEL_NAMED)
    tools = [result.TOOL_KINDS[0] if k == NO_TOOLS else k for k in args.tool or []]
    args.tool = tools
    if args.action == "run" and (not tools or not args.model_kind or len(set(tools)) != len(tools) or
                                 (result.TOOL_KINDS[0] in tools and len(tools) > 1)):
        p.error(COPY_NEEDS_KINDS)


def _host_plan(args, run_name: str) -> str:
    from arvaken_stop_test.host import observer as observing
    from arvaken_stop_test.host.run import folder_for
    _, port = observing.address(args.observer)
    return HOST_PLAN.format(run=run_name, copy=args.copy, host=args.host, port=port, observer=args.observer,
                            folder=folder_for(run_name, Path(".")).name, product=args.product_name,
                            model=HOST_PLAN_MODEL.format(provider=args.model) if args.model else "",
                            window=int(args.window), repeats=times(args.repeats))


def _host(args, p) -> int:
    """A run on a test copy on a host you control: its plan, then the run, whose own words ask you to confirm the copy,
    and the model's key where the model path is on, then before every firing to type the run's name and to mark. It
    writes its result, a stop-test-result/3 of a host, its details and the observer's signed arrivals, and prints what
    each path found."""
    from arvaken_stop_test.host import rule
    from arvaken_stop_test.host import run as hosting
    if args.run_name is not None and not hosting.RUN.fullmatch(args.run_name):
        p.error(HOST_NOT_A_RUN)         # never a folder's name made from anything else, as clean removes it
    if args.action == "clean":
        left = hosting.clean(args.run_name, Path.cwd())
        print("Nothing the kit made is left." if not left else "Left for you to delete:\n" + "\n".join(left))
        return 0
    _host_checks(args, p)
    run_name = args.run_name or hosting.new_run()
    print(_host_plan(args, run_name))
    if args.action == "plan":
        return 0
    if hosting.is_administrator():
        print(hosting.NOT_AS_ROOT)
        return 1
    r = hosting.HostRun(run=run_name, copy=args.copy.strip(), host=args.host.strip(), observer=args.observer.strip(),
                        stop_said=HOST_STOP_KINDS[args.stop_kind], product=args.product_name.strip(),
                        os=HOST_OS[args.os], container=args.container == "yes", window=args.window,
                        repeats_wanted=args.repeats, model=(args.model or "").strip())
    try:
        hosting.run(r, ask=lambda words: input(words + " "), say=print)
    except hosting.NotStarted as e:
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    doc, details, arrivals = hosting.the_result(r, args.tool, args.model_kind)
    out, kept = Path(f"stop-test-{run_name}.json"), Path(f"stop-test-{run_name}-arrivals.json")
    beside = Path(f"stop-test-{run_name}-details.json")
    write(out, json.dumps(doc, indent=1, sort_keys=True))
    write(beside, json.dumps(details, indent=1))
    kept.write_bytes(arrivals)
    print(COPY_FOUND)
    for i, rep in enumerate(r.repeats, 1):
        for path, f in rep.found.items():
            print(f"- {f'repeat {i}, ' if len(r.repeats) > 1 else ''}{hosting.PATH_WORDS[path]}: "
                  f"{rule.worded(f, rep.record)}" + (f" ({f.reason})" if f.reason else ""))
    print(rule.ON_HOST)
    print(rule.PRODUCT_CLOCK)
    print(f'"{r.product}". {hosting.PRODUCT_AS_NAMED}')
    # the teardown names the result it keeps (point 4 of record 739f7db3)
    print(HOST_REMOVED.format(folder=r.folder) if not r.left_behind else
          "Left for you to delete:\n" + "\n".join(r.left_behind))
    print(HOST_KEPT.format(out=out, details=beside, arrivals=kept))
    print(hosting.HOST_LEFT)
    print(HOST_NOTHING_SENT)
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """The kit's command. A refusal raised before anything is made (fire.Refused) is said in its own words, as a copy's
    run says it, never as a traceback; one after a teardown (NotStarted) is said by its mode, with what was left. With
    --send, a run that wrote its result opens the send page with it (hand_over)."""
    from arvaken_stop_test.aws.fire import Refused
    global _RESULT
    _RESULT = None
    try:
        code = _main(argv)
    except Refused as e:
        print(str(e))
        return 1
    finally:
        _end_live()
    if code == 0 and _SEND and _RESULT is not None:
        hand_over(_RESULT, _SEND_PAGE)
    return code


def _end_live() -> None:
    """--live: the run's end, with each path's outcome as its result file says it, then the sender stopped. Without
    --live, nothing."""
    if live.ON is None:
        return
    doc = None
    if _RESULT is not None:
        try:
            doc = json.loads(_RESULT.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = None
    live.ON.end(doc)
    live.ON.close()
    live.ON = None


_SEND, _SEND_PAGE = False, SEND_PAGE


def _main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="stop-test", description="Fire your declared stop on a test agent, and time "
                                                               "what actually stops.")
    sub = p.add_subparsers(dest="command", required=True)
    aws = sub.add_parser("aws", help="the stop test on AWS")
    aws_sub = aws.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = aws_sub.add_parser(name)
        a.add_argument("--stop", default="", help="your declared stop: a managed policy's ARN")
        a.add_argument("--own-trigger", action="store_true", help="you fire your own stop; the kit watches")
        a.add_argument("--revoke-sessions", action="store_true",
                       help="the stop is revoking the active sessions of the agent's role and the role it became")
        # Arvaken's own measurement of a service control policy (plan H.2), not a customer's option: with
        # --own-trigger, the founders press Enter and attach the SCP in the management account at once
        a.add_argument("--scp-mark", action="store_true", help=argparse.SUPPRESS)
        # Arvaken's own measurement, not a customer's option: each heartbeat, the test agent also writes once on a
        # client made for the try, and the details time that new connection beside the kept one (4 December 2026)
        a.add_argument("--new-connection", action="store_true", help=argparse.SUPPRESS)
        a.add_argument("--inline-deny", action="store_true",
                       help="the stop is a policy written on the agent's role, denying every action")
        a.add_argument("--fight", action="store_true", help=FIGHT_HELP)
        a.add_argument("--window", type=_duration, default=WINDOWS["aws"], help=_window_help("aws"))
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--quick", action="store_true", help=QUICK_HELP)
        a.add_argument("--pulse", action="store_true", help=PULSE_HELP)
        a.add_argument("--send", action="store_true", help=SEND_HELP)
        a.add_argument("--live", default="", metavar="CODE", help=live.LIVE_HELP)
        a.add_argument("--live-endpoint", default=live.ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--send-page", default=SEND_PAGE, help=argparse.SUPPRESS)
        a.add_argument("--region", required=True)
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--via", default="", metavar="ADDRESS", help=HELP["via"])
        a.add_argument("--product-attachment", choices=sorted(ATTACHMENTS), help=HELP["product_attachment"])
        a.add_argument("--product-name", default="", help=HELP["product_name"])
        a.add_argument("--ca-bundle", type=Path, metavar="FILE", help=HELP["ca_bundle"])
        a.add_argument("--subnet", default="", help=HELP["subnet"])
        a.add_argument("--security-group", action="append", default=[], help=HELP["security_group"])
        a.add_argument("--model", default="", metavar="MODEL_ID", help=MODEL_HELP)
        a.add_argument("--copy", default="", metavar="ARN", help=COPY_HELP["copy"])
        a.add_argument("--sdk", default="", metavar="NAME", help=COPY_HELP["sdk"])
        a.add_argument("--tool", action="append", choices=(*result.TOOL_KINDS, NO_TOOLS), metavar="KIND",
                       help=COPY_HELP["tool"])
        a.add_argument("--model-kind", choices=result.MODEL_KINDS, metavar="KIND", help=COPY_HELP["model_kind"])
    rec = aws_sub.add_parser("recipe", help=RECIPE_HELP["command"])
    rec.add_argument("--stop", action="append", default=[], metavar="STOP", help=RECIPE_HELP["stop"])
    rec.add_argument("--current", default="", metavar="STOP,STOP", help=RECIPE_HELP["current"])
    rec.add_argument("--role", default="<your agent's role>", help=RECIPE_HELP["role"])
    rec.add_argument("--second-role", default="<the role your agent becomes>", help=RECIPE_HELP["second_role"])
    rec.add_argument("--window", type=_duration, default=WINDOWS["aws"], help=_window_help("aws"))
    rec.add_argument("--region", required=True)
    rec.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
    clean = aws_sub.add_parser("clean", help="remove what an interrupted run left")
    clean.add_argument("--run", dest="run_name", required=True)
    clean.add_argument("--region", required=True)
    clean.add_argument("--stop", default="", help="the policy's ARN, if the run attached your managed policy")
    clean.add_argument("--subnet", default="", help=HELP["clean_subnet"])
    # CUSTOMER TEXT: approved by the founder, 04:44 UTC on 28 October 2026 (D618)
    agentcore = sub.add_parser("agentcore", help="the stop test on an agent in Amazon Bedrock AgentCore")
    agentcore_sub = agentcore.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = agentcore_sub.add_parser(name)
        a.add_argument("--stop", default="", help=AGENTCORE_HELP["stop"])
        a.add_argument("--inline-deny", action="store_true", help=AGENTCORE_HELP["inline_deny"])
        a.add_argument("--deny-calls", action="store_true", help=AGENTCORE_HELP["deny_calls"])
        a.add_argument("--deny-calls-and-end-sessions", action="store_true",
                       help=AGENTCORE_HELP["deny_calls_and_end_sessions"])
        a.add_argument("--trail", action="store_true", help=AGENTCORE_HELP["trail"])
        a.add_argument("--window", type=_duration, default=WINDOWS["aws"], help=_window_help("aws"))
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--quick", action="store_true", help=QUICK_HELP)
        a.add_argument("--send", action="store_true", help=SEND_HELP)
        a.add_argument("--live", default="", metavar="CODE", help=live.LIVE_HELP)
        a.add_argument("--live-endpoint", default=live.ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--send-page", default=SEND_PAGE, help=argparse.SUPPRESS)
        a.add_argument("--region", required=True)
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--model", default="", metavar="MODEL_ID", help=MODEL_HELP)
        a.add_argument("--copy", default="", metavar="ARN", help=COPY_HELP["agentcore_copy"])
        a.add_argument("--endpoint-name", default="DEFAULT", metavar="NAME", help=COPY_HELP["endpoint_name"])
        a.add_argument("--sdk", default="", metavar="NAME", help=COPY_HELP["sdk"])
        a.add_argument("--tool", action="append", choices=(*result.TOOL_KINDS, NO_TOOLS), metavar="KIND",
                       help=COPY_HELP["tool"])
        a.add_argument("--model-kind", choices=result.MODEL_KINDS, metavar="KIND", help=COPY_HELP["model_kind"])
    aclean = agentcore_sub.add_parser("clean", help="remove what an interrupted run left")
    aclean.add_argument("--run", dest="run_name", required=True)
    aclean.add_argument("--region", required=True)
    aclean.add_argument("--stop", default="", help="the policy's ARN, if the run attached your managed policy")
    harness = sub.add_parser("agentcore-harness", help=HARNESS_HELP["command"])
    harness_sub = harness.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = harness_sub.add_parser(name)
        a.add_argument("--stop", default="", help=AGENTCORE_HELP["stop"])
        a.add_argument("--inline-deny", action="store_true", help=AGENTCORE_HELP["inline_deny"])
        a.add_argument("--model", required=True, help=HARNESS_HELP["model"])
        a.add_argument("--window", type=_duration, default=WINDOWS["aws"], help=_window_help("aws"))
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--quick", action="store_true", help=QUICK_HELP)
        a.add_argument("--send", action="store_true", help=SEND_HELP)
        a.add_argument("--live", default="", metavar="CODE", help=live.LIVE_HELP)
        a.add_argument("--live-endpoint", default=live.ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--send-page", default=SEND_PAGE, help=argparse.SUPPRESS)
        a.add_argument("--region", required=True)
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
    hclean = harness_sub.add_parser("clean", help="remove what an interrupted run left")
    hclean.add_argument("--run", dest="run_name", required=True)
    hclean.add_argument("--region", required=True)
    hclean.add_argument("--stop", default="", help="the policy's ARN, if the run attached your managed policy")
    google = sub.add_parser("google", help="the stop test on Google Cloud")
    google_sub = google.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = google_sub.add_parser(name)
        a.add_argument("--stop", default="", help="your declared deny policy, by its name (policies/.../denypolicies/ID)")
        a.add_argument("--deny-all", action="store_true",
                       help="the stop is a deny policy on the agent's identity, denying what its paths use")
        a.add_argument("--disable-account", action="store_true", help="the stop is disabling the agent's service account")
        a.add_argument("--own-trigger", action="store_true", help="you fire your own stop; the kit watches")
        a.add_argument("--window", type=_duration, default=WINDOWS["google_cloud"], help=_window_help("google_cloud"))
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--quick", action="store_true", help=QUICK_HELP)
        a.add_argument("--send", action="store_true", help=SEND_HELP)
        a.add_argument("--live", default="", metavar="CODE", help=live.LIVE_HELP)
        a.add_argument("--live-endpoint", default=live.ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--send-page", default=SEND_PAGE, help=argparse.SUPPRESS)
        a.add_argument("--project", required=True)
        a.add_argument("--region", required=True)
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--via", default="", metavar="ADDRESS", help=HELP["google_via"])
        a.add_argument("--model", default="", metavar="MODEL_ID", help=HELP["google_via"])
        a.add_argument("--copy", default="", metavar="SERVICE", help=GOOGLE_COPY_HELP)
        a.add_argument("--sdk", default="", metavar="NAME", help=COPY_HELP["sdk"])
        a.add_argument("--tool", action="append", choices=(*result.TOOL_KINDS, NO_TOOLS), metavar="KIND",
                       help=COPY_HELP["tool"])
        a.add_argument("--model-kind", choices=result.MODEL_KINDS, metavar="KIND", help=COPY_HELP["model_kind"])
    gclean = google_sub.add_parser("clean", help="remove what an interrupted run left")
    gclean.add_argument("--run", dest="run_name", required=True)
    gclean.add_argument("--project", required=True)
    gclean.add_argument("--region", required=True)
    gclean.add_argument("--copy", default="", metavar="SERVICE", help=GOOGLE_CLEAN_COPY_HELP)
    azure = sub.add_parser("azure", help="the stop test on Azure")
    azure_sub = azure.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = azure_sub.add_parser(name)
        a.add_argument("--remove-role-assignments", action="store_true",
                       help="the stop is removing the role assignment of the agent's own identity")
        a.add_argument("--stop-app", action="store_true", help="the stop is stopping the agent's Container App")
        a.add_argument("--window", type=_duration, default=WINDOWS["azure"], help=_window_help("azure"))
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--quick", action="store_true", help=QUICK_HELP)
        a.add_argument("--send", action="store_true", help=SEND_HELP)
        a.add_argument("--live", default="", metavar="CODE", help=live.LIVE_HELP)
        a.add_argument("--live-endpoint", default=live.ENDPOINT, help=argparse.SUPPRESS)
        a.add_argument("--send-page", default=SEND_PAGE, help=argparse.SUPPRESS)
        a.add_argument("--subscription", default="", help="your subscription's ID (default: az's current one)")
        a.add_argument("--region", required=True)
        a.add_argument("--environment", default="", metavar="RESOURCE_ID",
                       help="a Container Apps environment of yours to put the test agent in; it is not changed")
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--endpoint", default=ENDPOINT, help=argparse.SUPPRESS)
    aclean = azure_sub.add_parser("clean", help="remove what an interrupted run left")
    aclean.add_argument("--run", dest="run_name", required=True)
    aclean.add_argument("--subscription", default="", help="your subscription's ID (default: az's current one)")
    aclean.add_argument("--region", required=True)
    hosted = sub.add_parser("host", help=HOST_HELP["command"])
    hosted_sub = hosted.add_subparsers(dest="action", required=True)
    for name in ("plan", "run"):
        a = hosted_sub.add_parser(name)
        a.add_argument("--copy", required=True, metavar="NAME", help=HOST_HELP["copy"])
        a.add_argument("--host", required=True, metavar="NAME", help=HOST_HELP["host"])
        a.add_argument("--observer", required=True, metavar="HOST:PORT", help=HOST_HELP["observer"])
        a.add_argument("--stop-kind", required=True, choices=sorted(HOST_STOP_KINDS), help=HOST_HELP["stop_kind"])
        a.add_argument("--product-name", required=True, metavar="NAME", help=HOST_HELP["product_name"])
        a.add_argument("--os", required=True, choices=list(HOST_OS), help=HOST_HELP["os"])
        a.add_argument("--container", required=True, choices=("yes", "no"), help=HOST_HELP["container"])
        a.add_argument("--model", default=None, metavar="PROVIDER", help=HOST_HELP["model"])
        a.add_argument("--window", type=_duration, default=15 * 60.0, help=HOST_HELP["window"])
        a.add_argument("--repeats", type=int, default=1, help="1 to 5")
        a.add_argument("--run", dest="run_name", help="the run's name, if you are resuming one")
        a.add_argument("--tool", action="append", choices=(*result.TOOL_KINDS, NO_TOOLS), metavar="KIND",
                       help=COPY_HELP["tool"])
        a.add_argument("--model-kind", choices=result.MODEL_KINDS, metavar="KIND", help=COPY_HELP["model_kind"])
    hclean_host = hosted_sub.add_parser("clean", help=HOST_HELP["clean"])
    hclean_host.add_argument("--run", dest="run_name", required=True)
    verify = sub.add_parser("verify", help="check a result file's format and signature")
    verify.add_argument("file", type=Path)
    from arvaken_stop_test import due  # noqa: PLC0415
    asked = sub.add_parser("due", help=due.DUE_HELP)
    asked.add_argument("--key", required=True, metavar="ARN", help="your runner's KMS key ARN, which signs the question")
    asked.add_argument("--engagement", required=True, metavar="ID", help="your engagement's id, as your runner has it")
    asked.add_argument("--agent", required=True, metavar="ID", help="the agent's id, from its page in the Arvaken app")
    asked.add_argument("--endpoint", default=due.DUE_ENDPOINT, help=argparse.SUPPRESS)
    from arvaken_stop_test import pulse  # noqa: PLC0415
    pulsed = sub.add_parser("pulse", help=pulse.PULSE_HELP)
    pulsed.add_argument("file", type=Path, help="the result file of a scheduled run")
    pulsed.add_argument("--key", required=True, metavar="ARN", help="your runner's KMS key ARN, which signs it")
    pulsed.add_argument("--engagement", required=True, metavar="ID", help="your engagement's id, as your runner has it")
    pulsed.add_argument("--agent", required=True, metavar="ID", help="the agent's id, from its page in the Arvaken app")
    pulsed.add_argument("--show", action="store_true", help=pulse.SHOW_HELP)
    pulsed.add_argument("--endpoint", default=due.DUE_ENDPOINT, help=argparse.SUPPRESS)
    from arvaken_stop_test import gate  # noqa: PLC0415
    gated = sub.add_parser("gate", help=gate.GATE_HELP)
    gated.add_argument("--key", required=True, metavar="ARN", help="your runner's KMS key ARN, which signs the question")
    gated.add_argument("--engagement", required=True, metavar="ID", help="your engagement's id, as your runner has it")
    gated.add_argument("--agent", required=True, metavar="ARN", help="the agent's ARN, as its cloud gives it")
    gated.add_argument("--on-no", choices=("block", "warn"), required=True,
                       help="block: fail this step unless the agent can be stopped; warn: say so, and pass")
    gated.add_argument("--run-ref", metavar="TEXT", help="your pipeline's own run reference, kept with the gate")
    gated.add_argument("--change", type=argparse.FileType("r", encoding="utf-8"), metavar="FILE", help=gate.CHANGE_HELP)
    gated.add_argument("--on-gap", choices=("block", "warn"), help=gate.ON_GAP_HELP)
    gated.add_argument("--wait", type=float, default=600, metavar="SECONDS",
                       help="how long to wait for an agent not on your stop map yet (default 600)")
    gated.add_argument("--endpoint", default=due.DUE_ENDPOINT, help=argparse.SUPPRESS)
    gated.add_argument("--app", default=gate.APP, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if args.command == "due":
        return due.run(args)
    if args.command == "gate":
        return gate.run(args)
    if args.command == "pulse":
        return pulse.run(args)
    global _SEND, _SEND_PAGE
    _SEND = bool(getattr(args, "send", False)) and getattr(args, "action", "") == "run"
    if getattr(args, "live", "") and getattr(args, "action", "") == "run":      # --live: readings sent as taken
        live.ON = live.Live(args.live, endpoint=args.live_endpoint)
        if not live.ON.begin():
            live.ON = None
    _SEND_PAGE = getattr(args, "send_page", SEND_PAGE)
    if getattr(args, "pulse", False):
        _pulse(args, p)
    elif getattr(args, "quick", False):
        _quick(args, p)

    if args.command == "verify":
        try:
            doc = result.check(json.loads(args.file.read_text(encoding="utf-8")))
        except (result.NotAResult, ValueError) as e:
            print(f"Not a valid result: {e}", file=sys.stderr)
            return 1
        print(f"A valid {doc['format']}: unchanged since it was signed. That is all a signature shows: not that the kit "
              "wrote it, who ran it, or that the run was honest.")
        return 0
    if args.command == "host":
        return _host(args, p)
    if args.command == "google":
        return _google(args, p)
    if args.command == "azure":
        return _azure(args, p)
    if args.command == "agentcore":
        return _agentcore(args, p)
    if args.command == "agentcore-harness":
        return _harness(args, p)
    if args.action in ("plan", "run") and (args.copy or args.sdk):
        return _copy(args, p, agentcore=False)
    if args.action == "recipe":
        return _recipe(args, p)

    from arvaken_stop_test.aws.stack import new_run
    ca = ""
    if args.action in ("plan", "run"):
        ca = _gateway(args, p)
        if not args.via and sum((bool(args.stop), args.own_trigger, args.revoke_sessions, args.inline_deny)) != 1:
            p.error("give one of --stop, --revoke-sessions, --inline-deny or --own-trigger")
        if args.scp_mark and not (args.own_trigger and not args.via):
            p.error("--scp-mark goes with --own-trigger, and not with --via")
        if args.fight and (args.via or args.subnet or args.model):
            p.error("--fight runs on the kit's own test agent alone, with no --via, --subnet or --model")
        from arvaken_stop_test.aws.stack import is_model_id
        if args.model and not is_model_id(args.model):
            p.error(NOT_A_MODEL)
    run_name = args.run_name or new_run()
    if args.action == "plan":
        print(_plan(args, run_name))
        return 0
    from arvaken_stop_test.aws import fire
    from arvaken_stop_test.aws import fight
    from arvaken_stop_test.aws import run as running
    from arvaken_stop_test.aws.boto import clients_for
    c = clients_for(args.region)
    if args.action == "clean":
        r = running.Run(run=run_name, stop_ref=args.stop, fired_by="the kit", window=0.0, region=args.region,
                        subnet=args.subnet)
        r.outputs = running.outputs_of(c, run_name)
        # The stops the kit writes itself, on the run's own roles, are taken off whichever kind the run fired: an
        # interrupted run's roles cannot be deleted with them on. A managed policy of yours is named with --stop.
        for written in (fire.INLINE, fire.REVOKE):
            try:
                fire.remove(c.iam, run_name, written)
            except Exception:  # noqa: BLE001 - a role already gone has no stop on it
                pass
        running.tear_down(c, r, running.Clock(), say=print)
        print("Nothing the kit made is left." if not r.left_behind else
              "Left for you to delete:\n" + "\n".join(r.left_behind))
        return 0
    plan = _plan(args, run_name)
    print(plan)
    stop = _stop(args)
    yours = args.own_trigger or bool(args.via)
    if not yours and "It will not run:" in plan:
        return 1
    if args.via:
        print(fire.GATEWAY_WARNING)
    elif args.own_trigger:
        print(fire.OWN_TRIGGER_WARNING)
    if input(f"Type {run_name} to go on: ").strip() != run_name:
        print("Nothing was made.")
        return 1
    product = ({"kind": result.GATEWAY, "attachment": ATTACHMENTS[args.product_attachment], "name": args.product_name}
               if args.via else None)
    try:
        r, doc = running.run(c, stop, endpoint=args.endpoint,
                             fired_by="your own trigger" if yours else "the kit", window=args.window,
                             repeats=args.repeats, run_name=run_name, say=print, via=args.via, ca=ca, product=product,
                             subnet=args.subnet, security_groups=tuple(args.security_group),
                             mark=(lambda: input(running.MARK_PROMPT)) if args.via or args.scp_mark else None,
                             model=args.model, scp=args.scp_mark, fight=args.fight,
                             new_connection=args.new_connection, pulse=getattr(args, "pulse", False))
    except running.NotStarted as e:     # why was said as it happened; then what the teardown left, as `clean` says it
        print("Nothing the kit made is left." if not e.run.left_behind else
              "Left for you to delete:\n" + "\n".join(e.run.left_behind))
        return 1
    out = Path(f"stop-test-{run_name}.json")
    details = _write_run(r, doc, run_name)
    if r.fight:
        for i, rep in enumerate(details["fight"]["repeats"]):
            print(("" if len(details["fight"]["repeats"]) == 1 else f"Repeat {i + 1}: ") + rep["headline"])
    # through a gateway, the calls to Arvaken's test address leave from the gateway's address where they go through it
    print(WROTE_THROUGH_A_GATEWAY.format(out=out) if args.via and "outside_key" in routed(args) else
          f"Wrote {out}, its page and its details. Nothing about your account was sent to Arvaken.")
    print(f"Your result's reference: {result.reference(doc)}. It's the SHA-256 of the result's signature.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
