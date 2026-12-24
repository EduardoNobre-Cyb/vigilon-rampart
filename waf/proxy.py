import logging
import os

import urllib3
from urllib3.util import SKIP_HEADER
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.wrappers import Request, Response

from waf.inspected import InspectedRequest
from waf.inspection import check_content, check_visitor, enforce

log = logging.getLogger("waf.proxy")

UPSTREAM = os.environ.get("WAF_UPSTREAM", "").strip().rstrip("/")
TRUSTED_PROXIES = int(os.environ.get("WAF_TRUSTED_PROXIES", "0"))
MAX_BODY = int(os.environ.get("WAF_MAX_BODY_MB", "10")) * 1024 * 1024

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}
REWRITTEN = {"content-length", "expect", "forwarded", "x-real-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-prefix"}

pool = urllib3.connection_from_url(UPSTREAM, maxsize=32, retries=False, timeout=urllib3.Timeout(connect=5, read=60)) if UPSTREAM else None


class ProxyRequest(Request):
    max_content_length = MAX_BODY
    max_form_memory_size = MAX_BODY


def get_client_ip(request: Request) -> str:
    if TRUSTED_PROXIES > 0:
        chain = [ip.strip() for ip in request.headers.get("X-Forwarded-For", "").split(",") if ip.strip()]
        if len(chain) >= TRUSTED_PROXIES:
            return chain[-TRUSTED_PROXIES]
    return request.remote_addr or "unknown"

def connection_headers(headers) -> set:
    named = {h.strip().lower() for h in headers.get("Connection", "").split(",") if h.strip()}
    return HOP_BY_HOP | named

def headers_for_site(request: Request, client_ip: str) -> dict:
    dropped = (connection_headers(request.headers) | REWRITTEN) - {"host"}
    headers = {k: v for k, v in request.headers.items() if k.lower() not in dropped}
    scheme = request.headers.get("X-Forwarded-Proto", "") if TRUSTED_PROXIES > 0 else ""
    headers["X-Real-IP"] = client_ip
    headers["X-Forwarded-For"] = client_ip
    headers["X-Forwarded-Host"] = request.host
    headers["X-Forwarded-Proto"] = scheme if scheme in ("http", "https") else request.scheme
    if "User-Agent" not in headers:
        headers["User-Agent"] = SKIP_HEADER
    return headers

def refuse(request: Request, status: int, message: str, rule: str = "") -> Response:
    if request.accept_mimetypes.best_match(["application/json", "text/html"]) == "text/html":
        page = (f"<!doctype html><meta charset=utf-8><title>Rampart</title>"
                f"<body style='font-family:sans-serif;text-align:center;margin-top:15vh'>"
                f"<h1>{message}</h1><p>Protected by Rampart</p>")
        response = Response(page, status, mimetype="text/html") 
    else:
        response = Response('{"error": "%s"}' % message, status, mimetype="application/json")
    if rule:
        response.headers["X-WAF-Rule"] = rule
    response.headers["Cache-Control"] = "no-store"
    return response

def refuse_verdict(request: Request, verdict: dict) -> Response:
    message = "Too many requests" if verdict["status"] == 429 else "Request blocked by protection layer"
    return refuse(request, verdict["status"], message, verdict["rule"])

def forward(request: Request, body: bytes, client_ip: str) -> Response:
    target = request.environ["RAW_URI"]
    try:
        answer = pool.urlopen(request.method, target, body=body or None, headers=headers_for_site(request, client_ip), redirect=False, assert_same_host=False, preload_content=False, decode_content=False)
    except urllib3.exceptions.HTTPError as exc:
        log.warning("The website did not answer: %s", exc)
        return refuse(request, 502, "The website is not responding")

    dropped = connection_headers(answer.headers) | {"x-waf-rule"}
    headers = [(k, v) for k, v in answer.headers.items() if k.lower() not in dropped]
    response = Response(answer.stream(64 * 1024, decode_content=False), status=answer.status, headers=headers)
    if "Content-Type" not in answer.headers:
        response.headers.pop("Content-Type", None)
    response.call_on_close(answer.close)
    return response


@ProxyRequest.application
def proxy_app(request: ProxyRequest) -> Response:
    if pool is None:
        return refuse(request, 503, "Rampart has no website to protect yet")
    if not request.environ.get("RAW_URI", "").startswith("/"):
        return refuse(request, 400, "Bad request")

    client_ip = get_client_ip(request)
    stopped = enforce(check_visitor(client_ip), client_ip, request.path)
    if stopped:
        return refuse_verdict(request, stopped)

    try:
        inspected = InspectedRequest(request)
    except RequestEntityTooLarge:
        return refuse(request, 413, "Request is too large")

    stopped = enforce(check_content(inspected, client_ip), client_ip, request.path)
    if stopped:
        return refuse_verdict(request, stopped)
    return forward(request, inspected.body, client_ip)