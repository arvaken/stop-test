"""Azure Resource Manager's REST API, as the kit calls it: the standard library, with the customer's own sign-in from
the Azure CLI (`az`), as Azure Cloud Shell has it. No Azure library is needed.

`Azure` is what the run is given: the command line makes one from az, and the tests a fake that answers the same calls.
A refusal is raised with Azure's status and its error's code, never its message, which can name what was asked for.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

ARM = "https://management.azure.com"
# az gives back the token it holds, which may be most of an hour old: so one is asked for again every few minutes, and
# at once when Azure refuses one (Azure.call), as google/api.py does with gcloud's.
TOKEN_LIFE = 4 * 60.0
TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]+")
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NOT_A_TOKEN = "az account get-access-token gave back no token"


class NotAToken(Exception):
    def __init__(self) -> None:
        super().__init__(NOT_A_TOKEN)


class AzureError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(f"Azure answered {status} {code}")
        self.status, self.code = status, code


def az() -> str:
    found = shutil.which("az") or shutil.which("az.cmd")
    if not found:
        raise FileNotFoundError("the Azure CLI (az) is not installed or not on the PATH")
    return found


def run_az(args: list[str]) -> str:
    return subprocess.run([az(), *args], capture_output=True, text=True, check=True).stdout


def last_line(printed: str) -> str:
    lines = [line.strip() for line in printed.splitlines() if line.strip()]
    return lines[-1] if lines else ""


class Tokens:
    """The customer's token for Azure Resource Manager, from az, kept for most of its life."""

    def __init__(self, run: Callable[[list[str]], str] | None = None, clock: Callable[[], float] = time.time):
        self._run = run or run_az
        self._clock = clock
        self._token, self._until = "", 0.0

    def forget(self) -> None:
        self._token, self._until = "", 0.0

    def access(self) -> str:
        if not self._token or self._clock() >= self._until:
            token = last_line(self._run(["account", "get-access-token", "--resource", ARM + "/",
                                         "--query", "accessToken", "-o", "tsv"]))
            if not TOKEN.fullmatch(token):
                raise NotAToken()
            self._token, self._until = token, self._clock() + TOKEN_LIFE
        return self._token

    def subscription(self) -> str:
        found = last_line(self._run(["account", "show", "--query", "id", "-o", "tsv"]))
        if not GUID.fullmatch(found):
            raise ValueError("az account show gave back no subscription id")
        return found

    def account(self) -> str:
        return last_line(self._run(["account", "show", "--query", "user.name", "-o", "tsv"]))


class Azure:
    """One subscription's calls, each a REST request to Azure Resource Manager with the customer's token. A call to
    any other address (the test agent's) is made with `call_url`, without that token."""

    def __init__(self, subscription: str, region: str, tokens: Tokens | None = None, timeout: float = 30.0):
        self.subscription, self.region, self.tokens, self.timeout = subscription, region, tokens or Tokens(), timeout

    def call(self, method: str, path: str, body: Any = None) -> Any:
        """`path` is Resource Manager's, from /subscriptions/... with its api-version."""
        data = json.dumps(body).encode() if body is not None else None
        for asked in (1, 2):
            headers = {"Authorization": f"Bearer {self.tokens.access()}", "Content-Type": "application/json"}
            request = urllib.request.Request(ARM + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as r:  # noqa: S310 - https, built here
                    text = r.read()
                break
            except urllib.error.HTTPError as e:
                if e.code == 401 and asked == 1:
                    self.tokens.forget()
                    continue
                raise refusal(e) from None
        return json.loads(text) if text else {}

    def call_url(self, method: str, url: str, body: Any = None, headers: dict[str, str] | None = None,
                 timeout: float | None = None) -> Any:
        """A call to the test agent: its own address, with the run's key in a header, never the customer's token."""
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method,
                                         headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as r:  # noqa: S310 - https, built here
                text = r.read()
        except urllib.error.HTTPError as e:
            raise refusal(e) from None
        return json.loads(text) if text else {}


def refusal(e: urllib.error.HTTPError) -> AzureError:
    """Azure's refusal, by its status and its error's code, never its message. The test agent's own refusal is its
    error's code alone ({"error": "NotTheRunsKey"}); an answer with no code of either shape (the app's ingress, where
    the agent did not answer) is "HTTP"."""
    code = "HTTP"
    try:
        error = json.loads(e.read() or b"{}").get("error", {})
        code = error if isinstance(error, str) else str(error.get("code") or "HTTP")
    except (ValueError, AttributeError):
        pass
    return AzureError(e.code, code[:64])
