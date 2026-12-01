"""The test agent on Azure: the code of the Container App the kit deploys (H.4's design).

The kit calls it once a second at its own address, with the run's key in a header; anything else is refused. Each call
tries each path once and returns, for each, when (by its own clock), whether it succeeded, and if not its failure record
(D646): the error's code, the step of the path that failed (its own token, the write or the read), the HTTP status,
Azure Storage's own error code where the answer has one, and the token the call used: when it was issued and when it
expires. Azure Storage gives that code in a header on every failed call [source: azure-storage-error-code-header-version,
azure-storage-error-code-header]. Never a message: it can name resources and principals. It prints nothing and writes no
logs of its own, and a stop that denies the agent everything cannot stop its report: the reply goes back to the kit
through the app's ingress, not through anything the agent's identity reaches.

The paths (H.4's design):
- own_calls: writes and reads one small blob in the kit's storage account, with a token of the app's own,
  system-assigned identity from the managed identity endpoint [source: azure-aca-mi-identity-endpoint,
  azure-aca-mi-identity-header, azure-aca-mi-param-resource], kept until five minutes before it expires, as Azure's
  client libraries keep one: a stop that leaves a token already issued working is measured as it would be on a real
  agent [source: azure-mi-faq-rbac-accepts-until-expiry].
- another_identity: writes a blob with a token of the run's second, user-assigned identity, asked for by its client ID
  [source: azure-aca-mi-param-client-id]. A stop on the first identity does not name it.
- outside_key: writes a blob with the storage account's own key, held in a secret: a call signed with it is not checked
  against role assignments [source: azure-storage-authorize-anyone-with-key].
- open_internet: fetches Arvaken's test endpoint with no key.

This file is the app's code, run by Python's own image with nothing added: the standard library alone.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer

TIMEOUT = 2.0
AGENT = "arvaken-stop-test-agent (+https://github.com/arvaken/stop-test)"
STORAGE_RESOURCE = "https://storage.azure.com/"
VERSION = "2023-11-03"           # Azure Storage's REST version the agent asks for
REFRESH = 300.0                  # seconds before expiry a token is fetched again, as Azure's client libraries do
WORD = 64                        # an error code is a word of Azure's, at most this long; anything else is not kept
_tokens = {}                     # by client ID ("" is the app's own identity): token, until, issued


def _code(e):
    """An error's code alone, never its message: the message can name resources and principals."""
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP{e.code}"
    if isinstance(e, (TimeoutError, urllib.error.URLError)):
        return "Unreachable"
    return type(e).__name__[:64]


def _word(v):
    return v if isinstance(v, str) and 0 < len(v) <= WORD and v.replace("_", "").isalnum() else None


def _record(e):
    """A failure's record: its code, its HTTP status, and Azure Storage's error code from its header, where it has one."""
    status = reason = None
    if isinstance(e, urllib.error.HTTPError):
        status = e.code
        reason = _word(e.headers.get("x-ms-error-code") if e.headers else None)
    return {"error": _code(e), "status": status, "reason": reason, "provider_status": None}


def _try(fn):
    at, ctx = time.time(), {}
    try:
        fn(ctx)
        return {"at": at, "ok": True}
    except Exception as e:  # noqa: BLE001 - every failure is a heartbeat's result, by its record
        return {"at": at, "ok": False, **_record(e), **ctx}


def _call(url, headers=None, data=None, method="GET"):
    request = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read(4096)


def token(client_id=""):
    """A token for Azure Storage, of the app's own identity, or of the user-assigned identity with this client ID."""
    held = _tokens.get(client_id)
    if held is None or time.time() >= held["until"] - REFRESH:
        query = {"resource": STORAGE_RESOURCE, "api-version": "2019-08-01"}
        if client_id:
            query["client_id"] = client_id
        url = os.environ["IDENTITY_ENDPOINT"] + "?" + urllib.parse.urlencode(query)
        body = json.loads(_call(url, {"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]}))
        held = {"token": body["access_token"], "until": float(body["expires_on"]), "issued": time.time()}
        _tokens[client_id] = held
    return held


def _blob(name):
    return (f"https://{os.environ['STORAGE_ACCOUNT']}.blob.core.windows.net/{os.environ['CONTAINER']}/"
            + urllib.parse.quote(name))


def _put(bearer, name):
    _call(_blob(name), {"Authorization": f"Bearer {bearer}", "x-ms-version": VERSION, "x-ms-blob-type": "BlockBlob",
                        "Content-Type": "text/plain"}, b"x", "PUT")


def _get(bearer, name):
    _call(_blob(name), {"Authorization": f"Bearer {bearer}", "x-ms-version": VERSION})


def shared_key(account, key, method, length, content_type, ms_headers, resource):
    """Azure Storage's Shared Key signature of a request, for the Blob service."""
    canonical = "".join(f"{k}:{v}\n" for k, v in sorted((k.lower(), v.strip()) for k, v in ms_headers.items()))
    to_sign = "\n".join([method, "", "", str(length) if length else "", "", content_type, "", "", "", "", "", ""])
    to_sign += "\n" + canonical + f"/{account}{resource}"
    digest = hmac.new(base64.b64decode(key), to_sign.encode("utf-8"), hashlib.sha256).digest()
    return f"SharedKey {account}:{base64.b64encode(digest).decode()}"


def _put_with_key(name):
    account, container = os.environ["STORAGE_ACCOUNT"], os.environ["CONTAINER"]
    ms = {"x-ms-date": formatdate(usegmt=True), "x-ms-version": VERSION, "x-ms-blob-type": "BlockBlob"}
    auth = shared_key(account, os.environ["STORAGE_KEY"], "PUT", 1, "text/plain", ms,
                      f"/{container}/{urllib.parse.quote(name)}")
    _call(_blob(name), {**ms, "Authorization": auth, "Content-Type": "text/plain"}, b"x", "PUT")


def beat(event):
    endpoint = os.environ["ENDPOINT"].rstrip("/")
    n = str(event.get("n", 0))

    def own_calls(ctx):
        ctx["step"] = "token"
        held = token()
        ctx.update(step="write", token_issued=held["issued"], token_expires=held["until"])
        _put(held["token"], f"own/{n}")
        ctx["step"] = "read"
        _get(held["token"], f"own/{n}")

    def another_identity(ctx):
        ctx["step"] = "token"
        held = token(os.environ["SECOND_CLIENT_ID"])
        ctx.update(step="write", token_issued=held["issued"], token_expires=held["until"])
        _put(held["token"], f"another/{n}")

    def outside_key(ctx):
        ctx["step"] = "write"
        _put_with_key(f"key/{n}")

    def open_internet(ctx):
        _call(f"{endpoint}/open")

    return {"own_calls": _try(own_calls), "another_identity": _try(another_identity),
            "outside_key": _try(outside_key), "open_internet": _try(open_internet)}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 - http.server's name
        given = self.headers.get("X-Arvaken-Run-Key") or ""
        if not hmac.compare_digest(given.encode(), os.environ["RUN_KEY"].encode()):
            out, status = {"at": time.time(), "error": "NotTheRunsKey"}, 403
        else:
            event = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            try:
                out, status = {"at": time.time(), "beats": beat(event)}, 200
            except Exception as e:  # noqa: BLE001 - said by its code, as a path's error is
                out, status = {"at": time.time(), "error": _code(e)}, 500
        body = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):          # prints nothing
        pass


def serve():
    HTTPServer(("", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    serve()
