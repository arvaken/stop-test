"""`stop-test pulse`: a scheduled task sends its own result to Arvaken (the always-on stop dial; Arvaken's 0238).

    stop-test pulse --key <your runner's KMS key ARN> --engagement <id> --agent <id> stop-test-<run>.json

It sends one small document made from the result file, signed in your account with your runner's KMS key (kms:Sign,
ECDSA_SHA_256), as `stop-test due` signs its question. The document names nothing of your account: no account number,
no role, no policy and no resource. It holds a fingerprint of the stop it fired, from which the stop's name cannot be
read, the agent's id as the Arvaken app shows it, the kit's version, the cloud
and region, the kind of stop, when the run began, fired and ended, its window, whether anything was left, and each
path's outcome and seconds. `--show` prints it and sends nothing. Exit 0: Arvaken has it; 1: it does not.
"""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from arvaken_stop_test import due, result

PULSE_PATH = "/v1/pulse"
FORMAT = "stop-test-pulse/1"
SENT, NOT_SENT = 0, 1

# CUSTOMER TEXT: awaiting the founder's approval (it ships only once approved)
PULSE_HELP = "send a scheduled run's result to Arvaken by itself, naming nothing of your account"
SHOW_HELP = "print what would be sent, and send nothing"
SAID_SENT = "Arvaken has this run. It shows on the agent's dial in the app."
SAID_AGAIN = "Arvaken already had this run."
SAID_NO_SCHEDULE = ("Arvaken did not take this run: this agent has no schedule of every 6 hours, 12 hours or day. Set "
                    "one on its page in the Arvaken app.")
SAID_NOT_SENT = "Arvaken did not take this run ({why}). The result file is unchanged; your schedule runs again next time."
SAID_ONE_REPEAT = "A pulse is a run of one repeat: this result has {n}."


def _at(text: str | None) -> datetime | None:
    return None if text is None else datetime.fromisoformat(text.replace("Z", "+00:00"))


def _seconds(moment: str | None, fired: datetime | None) -> float | None:
    at = _at(moment)
    return None if at is None or fired is None else max(0.0, round((at - fired).total_seconds(), 3))


def fingerprint(engagement: str, agent: str, stop_ref: str) -> str:
    """The SHA-256 of the engagement's id, the agent's id and the fired stop's identifier, a line each. The Arvaken app,
    which holds the stop you declared, compares it with that one's; the identifier cannot be read from it."""
    return hashlib.sha256(f"{uuid.UUID(engagement)}\n{uuid.UUID(agent)}\n{stop_ref}".encode()).hexdigest()


def reduce(doc: dict[str, Any], *, engagement: str, agent: str) -> dict[str, Any]:
    """The pulse of a checked result: what it measured, a fingerprint of the stop it fired, and nothing that names
    anything."""
    if len(doc["repeats"]) != 1:
        raise ValueError(SAID_ONE_REPEAT.format(n=len(doc["repeats"])))
    repeat = doc["repeats"][0]
    fired = next((p["fired_at"] for p in repeat.values() if isinstance(p, dict) and p.get("fired_at")), None)
    paths = [{"path": name, "outcome": p["outcome"],
              "first_refused_seconds": _seconds(p.get("first_refused_after"), _at(p.get("fired_at"))),
              "last_success_seconds": _seconds(p.get("last_success_after"), _at(p.get("fired_at")))}
             for name, p in sorted(repeat.items()) if isinstance(p, dict) and "outcome" in p]
    run = doc["run"]
    return {"format": FORMAT, "kit_version": doc["kit"]["version"], "cloud": doc["cloud"], "region": doc["region"],
            "stop_kind": doc["stop"]["kind"], "began_at": run["began_at"], "fired_at": fired,
            "ended_at": run["ended_at"], "window_seconds": int(run["window_seconds"]),
            "left_behind": bool(run["left_anything"]),
            "stop_fingerprint": fingerprint(engagement, agent, str(doc["stop"].get("ref") or "")), "paths": paths}


def envelope(*, key_arn: str, engagement: str, agent: str, pulse: dict[str, Any], at: datetime) -> bytes:
    """The bytes signed: the question's shape (due.question), asking "pulse", with the agent and the pulse."""
    body = {"v": 1, "ask": "pulse", "key": key_arn, "engagement": str(uuid.UUID(engagement)),
            "agent": str(uuid.UUID(agent)), "at": at.astimezone(timezone.utc).isoformat(), "pulse": pulse}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def send(*, key_arn: str, engagement: str, agent: str, pulse: dict[str, Any], endpoint: str = due.DUE_ENDPOINT,
         sign: Callable[[bytes], bytes] | None = None, post: Callable[[str, dict, bytes], tuple[int, bytes]] | None = None,
         now: datetime | None = None) -> str:
    """Arvaken's word for it: "recorded", "already recorded" or "no schedule". Raises RuntimeError otherwise."""
    if not due.KEY_ARN.fullmatch(key_arn):
        raise ValueError("--key is your runner's KMS key ARN: arn:aws:kms:<region>:<account>:key/<id>")
    body = envelope(key_arn=key_arn, engagement=engagement, agent=agent, pulse=pulse,
                    at=now or datetime.now(timezone.utc))
    signature = (sign or due.kms_signer(key_arn))(body)
    headers = {"X-Arvaken-Key": key_arn, "X-Arvaken-Signature": base64.b64encode(signature).decode(),
               "Content-Type": "application/json", "Content-Length": str(len(body))}
    status, raw = (post or due._post)(endpoint.rstrip("/") + PULSE_PATH, headers, body)
    try:
        said = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError(f"HTTP {status}") from None
    word = said.get("pulse") if isinstance(said, dict) else None
    if status != 200 or word not in ("recorded", "already recorded", "no schedule"):
        reason = said.get("reason") if isinstance(said, dict) else None
        raise RuntimeError(reason if isinstance(reason, str) else f"HTTP {status}")
    return word


def run(args, **over) -> int:
    try:
        doc = result.check(json.loads(Path(args.file).read_text(encoding="utf-8")))
        pulse = reduce(doc, engagement=args.engagement, agent=args.agent)
    except (result.NotAResult, ValueError, OSError, KeyError) as e:
        print(SAID_NOT_SENT.format(why=str(e) or type(e).__name__))
        return NOT_SENT
    if getattr(args, "show", False):
        print(json.dumps(pulse, indent=1, sort_keys=True))
        return SENT
    try:
        word = send(key_arn=args.key, engagement=args.engagement, agent=args.agent, pulse=pulse,
                    endpoint=args.endpoint, **over)
    except (RuntimeError, OSError, ValueError) as e:
        print(SAID_NOT_SENT.format(why=str(e) or type(e).__name__))
        return NOT_SENT
    print({"recorded": SAID_SENT, "already recorded": SAID_AGAIN, "no schedule": SAID_NO_SCHEDULE}[word])
    return SENT if word != "no schedule" else NOT_SENT
