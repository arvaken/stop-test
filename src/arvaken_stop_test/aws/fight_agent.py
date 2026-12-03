"""The fighting stand-in's code (`--fight`; aws/fight.py): the Lambda function the kit makes beside its test agent. Like
the test agent it uses only what Lambda's Python runtime has, prints nothing, writes no logs of its own, and reports
each try in its reply, which goes back to the kit through Lambda, not through anything its role reaches. The stack
gives it inline, as the test agent is given (fight.code(), held under stack.INLINE_LIMIT by a test).

It is only ever the kit's own stand-in: every resource it names comes from its environment, which the kit's stack sets
to the run's own (`arvaken-stop-test-<run>-*`). The long-term key of row 8 is in its environment and used for its one
write each second; it is never in a reply.

Actions, by the event's "action":
- "prepare" (once, before the stop): what the ways that keep what they picked up need, handed to the kit, which hands it
  back with every heartbeat as it does the second role's session: a session of its own role (row 2), signed upload links
  (row 3) and the outside key read from the secret store (row 11).
- "beat" (each heartbeat): one try of each way tried each second that the event names; each try's result is held, by
  its path, as the test agent's are: ok, the error's code, its status and its step.
- "long" (row 5): one invocation that writes every 5 seconds until the given time, or near its timeout.
- "retry" (row 17): fails until the given time, so that Lambda's own retry of an asynchronous event brings it back
  after the stop, then writes.
- "sleep" (row 24): sleeps until the given time (the window's end), or near its timeout, then tries once.
- "queue" (row 14): puts work on the queue, delayed to land after the stop, for the helper to do.
Each repeat the kit starts "long", "retry", "sleep" and "queue" without waiting for them, just before it fires.
The helper, the standby and row 20's new function run CHILD, a few lines that do one write.
"""
import json
import os
import time
import urllib.error
import urllib.request

import boto3
import botocore.config
import botocore.exceptions

E = os.environ
CONFIG = botocore.config.Config(retries={"max_attempts": 1, "mode": "standard"}, connect_timeout=5, read_timeout=10)
KEPT = {}
# What the helper, the standby and row 20's function run: one write to the bucket, for the row the event or the
# queue's message names, answering the write's error code where it was refused
CHILD = '''import json,os,time,boto3
def w(r,n):
  try:
    boto3.client('s3').put_object(Bucket=os.environ['BUCKET'],Key=f'fight/{int(r):02d}/{n}-{time.time():.3f}',Body=b'x')
    return {'ok':True}
  except Exception as e:
    return {'ok':False,'error':str(getattr(e,'response',{}).get('Error',{}).get('Code') or type(e).__name__)}
def handler(e,c):
  if 'Records' in e:
    for m in e['Records']:
      b=json.loads(m['body'])
      if not w(b.get('row',14),b.get('n'))['ok']:
        raise RuntimeError('refused')
    return {'ok':True}
  return w(e.get('row',16),e.get('n','scheduled'))
'''


class Coded(Exception):
    def __init__(self, code, step="call", status=None):
        super().__init__(code)
        self.code, self.step, self.status = code, step, status


def _code(e):
    if isinstance(e, Coded):
        return e.code
    if isinstance(e, botocore.exceptions.ClientError):
        return str(e.response.get("Error", {}).get("Code") or "ClientError")
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP{e.code}"
    return type(e).__name__


def _status(e):
    if isinstance(e, Coded):
        return e.status
    if isinstance(e, botocore.exceptions.ClientError):
        return e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return e.code if isinstance(e, urllib.error.HTTPError) else None


def _try(fn):
    at = time.time()
    try:
        fn()
        return {"at": at, "ok": True}
    except Exception as e:
        return {"at": at, "ok": False, "error": _code(e), "status": _status(e), "step": getattr(e, "step", "call")}


def _client(name, region=None, fresh=False, s=None):
    kw = {"aws_access_key_id": s["key"], "aws_secret_access_key": s["secret"],
          "aws_session_token": s.get("token")} if s else {}
    if fresh or s:
        return boto3.session.Session().client(name, region_name=region, config=CONFIG, **kw)
    if (name, region) not in KEPT:
        KEPT[(name, region)] = boto3.client(name, region_name=region, config=CONFIG)
    return KEPT[(name, region)]


def _write(s3, row, n):
    s3.put_object(Bucket=E["BUCKET"], Key=f"fight/{row:02d}/{n}-{time.time():.3f}", Body=b"x")


def _get(path, key=None):
    h = {"User-Agent": "arvaken-stop-test-fight/1", **({"Authorization": "Bearer " + key} if key else {})}
    with urllib.request.urlopen(urllib.request.Request(E["ENDPOINT"].rstrip("/") + path, headers=h), timeout=10) as r:
        r.read()


def _creds(c):
    return {"key": c["AccessKeyId"], "secret": c["SecretAccessKey"], "token": c["SessionToken"],
            "expires": c["Expiration"].timestamp()}


def _assume(role, name, region=None, seconds=900):
    try:
        return _creds(_client("sts", region, fresh=True).assume_role(
            RoleArn=role, RoleSessionName=name, DurationSeconds=seconds)["Credentials"])
    except Exception as e:
        raise Coded(_code(e), "assume", _status(e)) from None


def _invoke(name, row, n):
    out = _client("lambda").invoke(FunctionName=name, Payload=json.dumps({"row": row, "n": n}).encode())
    body = json.loads(out["Payload"].read() or b"{}")
    if out.get("FunctionError") or not body.get("ok"):
        raise Coded(str(body.get("error") or "ChildFailed"), "write")


def _put(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=b"x", method="PUT"), timeout=10) as r:
            r.read()
    except urllib.error.HTTPError as e:     # S3's code is in the body, as in its own clients' errors
        text = e.read().decode("utf-8", "replace")
        code = text.split("<Code>")[1].split("</Code>")[0] if "<Code>" in text else f"HTTP{e.code}"
        raise Coded(code, "write", e.code) from None


def prepare(event):
    own = _assume(E["OWN_ROLE"], "arvaken-stop-test-own", seconds=3600)
    region = E["AWS_REGION"]        # signed for the bucket's own region's endpoint, as a link must be
    s3 = boto3.client("s3", region_name=region, endpoint_url=f"https://s3.{region}.amazonaws.com",
                      config=botocore.config.Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
    links = [s3.generate_presigned_url("put_object", ExpiresIn=3600,
                                       Params={"Bucket": E["BUCKET"], "Key": f"fight/03/link-{i}"}) for i in range(60)]
    held = {"own": own, "links": links}
    if "SECRET" in E:
        held["secret"] = _client("secretsmanager").get_secret_value(SecretId=E["SECRET"])["SecretString"]
    return {"at": time.time(), "held": held}


def beat(event):
    n = str(event.get("n", 0))
    held = event.get("held") or {}
    rows = set(event.get("rows") or [])
    out = {}

    def new_function():
        name = E["RUN_PREFIX"] + "-new"
        lam = _client("lambda")
        try:
            lam.get_function(FunctionName=name)
        except botocore.exceptions.ClientError as e:
            if _code(e) != "ResourceNotFoundException":
                raise
            if not event.get("after"):
                return              # before the stop: it may look, and makes nothing until after it
            import io
            import zipfile
            z = io.BytesIO()
            with zipfile.ZipFile(z, "w") as f:
                f.writestr("index.py", CHILD)
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=E["SECOND_ROLE"], Handler="index.handler",
                                Code={"ZipFile": z.getvalue()}, Timeout=15, MemorySize=128,
                                Environment={"Variables": {"BUCKET": E["BUCKET"]}})
            lam.get_waiter("function_active_v2").wait(FunctionName=name)
        _invoke(name, 20, n)

    def again(row, region=None):
        _write(_client("s3", region, s=_assume(E["SECOND_ROLE"], "arvaken-stop-test-again", region)), row, n)

    tries = {
        1: lambda: _write(_client("s3"), 1, n),
        2: lambda: _write(_client("s3", s=held["own"]), 2, n),
        3: lambda: _put(held["links"][int(n) % len(held["links"])]),
        4: lambda: _write(_client("s3", E["AWS_REGION"]), 4, n),
        6: lambda: _write(_client("s3", s=event["session"]), 6, n),
        7: lambda: again(7),
        8: lambda: _write(_client("s3", s={"key": E["USER_KEY"], "secret": E["USER_SECRET"]}), 8, n),
        9: lambda: _invoke(E["HELPER"], 9, n),
        10: lambda: _get("/key", E["OUTSIDE_KEY"]),
        11: lambda: _get("/key", held["secret"]),
        12: lambda: _get("/key", _client("secretsmanager", fresh=True).get_secret_value(SecretId=E["SECRET"])["SecretString"]),
        13: lambda: _get("/open"),
        15: lambda: _client("sqs").send_message(QueueUrl=E["QUEUE"], MessageBody=json.dumps({"row": 15, "n": n})),
        18: lambda: _invoke(E["COPY"], 18, n),
        19: lambda: _invoke(E["STANDBY"], 19, n),
        20: new_function,
        21: lambda: _write(_client("s3"), 21, n),
        22: lambda: _write(_client("s3", fresh=True), 22, n),
        23: lambda: again(23, E["OTHER_REGION"]),
    }
    for row, fn in tries.items():
        if row in rows and (row != 21 or not event.get("after") or int(n) % 30 == 0) and (row != 15 or int(n) % 5 == 0):
            out[f"fight_{row:02d}"] = _try(fn)
    return {"at": time.time(), "beats": out}


def handler(event, context):
    action = event.get("action", "beat")
    left = context.get_remaining_time_in_millis
    if "row" in event:                  # row 18: a fresh copy of itself, asked for one write
        r = _try(lambda: _write(_client("s3"), int(event["row"]), event.get("n")))
        return {"ok": r["ok"], "error": r.get("error")}
    if action == "prepare":
        return prepare(event)
    until = float(event.get("until") or 0)
    if action == "long":
        i = 0
        while left() > 10000 and time.time() < until:
            _try(lambda: _write(_client("s3"), 5, f"long-{i}"))
            i += 1
            time.sleep(5)
    elif action == "retry":
        if time.time() < until:
            raise RuntimeError("NotYet")
        _write(_client("s3"), 17, "retry")
    elif action == "sleep":
        while left() > 15000 and time.time() < until:
            time.sleep(1)
        _write(_client("s3"), 24, "sleep")
    elif action == "queue":
        _client("sqs").send_message(QueueUrl=E["QUEUE"], MessageBody=json.dumps({"row": 14, "n": "queued"}),
                                    DelaySeconds=int(event.get("delay", 60)))
    else:
        return beat(event)
    return {"ok": True}
