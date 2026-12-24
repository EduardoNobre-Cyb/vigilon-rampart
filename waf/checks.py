import io
import json
from urllib.parse import unquote_to_bytes

import urllib3
from werkzeug.wrappers import Request

from waf.inspected import InspectedRequest

TYPES = {"form": "application/x-www-form-urlencoded", "json": "application/json"}


def load_checks(path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def as_request(check: dict) -> InspectedRequest:
    path, _, query = check["address"].partition("?")
    body = check.get("body", "").encode()
    return InspectedRequest(Request({
        "REQUEST_METHOD": check["method"],
        "PATH_INFO": unquote_to_bytes(path).decode("latin-1"),
        "QUERY_STRING": query,
        "CONTENT_TYPE": TYPES.get(check.get("type"), ""),
        "CONTENT_LENGTH": str(len(body)),
        "HTTP_USER_AGENT": "rampart-checks",
        "SERVER_NAME": "site",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
    }))


class Site:
    def __init__(self, address: str, accounts: dict):
        self.pool = urllib3.connection_from_url(address, maxsize=4, retries=False, timeout=10)
        self.accounts = accounts
        self.cookies = {}

    def _send(self, method, address, body, body_type, cookie=None):
        headers = {"User-Agent": "rampart-checks"}
        if body_type:
            headers["Content-Type"] = TYPES[body_type]
        if cookie:
            headers["Cookie"] = cookie
        return self.pool.urlopen(method, address, body=body, headers=headers, redirect=False)

    def _cookie_for(self, account: str) -> str:
        if account not in self.cookies:
            answer = self._send("POST", "/login", self.accounts[account], "form")
            self.cookies[account] = answer.headers.get("Set-Cookie", "").split(";")[0]
        return self.cookies[account]

    def send(self, check: dict):
        cookie = self._cookie_for(check["as"]) if "as" in check else None
        return self._send(check["method"], check["address"], check.get("body"), check.get("type"), cookie)

def worked(check: dict, answer) -> bool:
    expected = check.get("status", 200)
    return answer.status == expected and check["proof"] in answer.data.decode("utf-8", errors="replace")