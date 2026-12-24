from waf.inspected import InspectedRequest
from waf.state import block_store, notifier, rate_limiter, save_config, shield_store, waf_engine, waf_status


def maybe_auto_block(client_ip: str):
    settings = waf_engine.auto_response
    if not settings["enabled"] or waf_engine.is_ip_blocked(client_ip):
        return
    hits = block_store.count_recent(client_ip, settings["window_seconds"])
    if hits >= settings["threshold"]:
        minutes = settings["window_seconds"] // 60
        reason = f"Auto-response: {hits} blocked requests in {minutes} min"
        waf_engine.block_ip(client_ip, reason=reason, by="auto-response")
        save_config()
        notifier.ip_auto_blocked(client_ip, reason=reason)

def record(client_ip: str, path: str, verdict: dict, blocked: bool):
    event = block_store.log_event(ip=client_ip, path=path, rule_name=verdict["rule"], reason=verdict["reason"], action="blocked" if blocked else "monitored")
    notifier.request_blocked(event)

def check_visitor(client_ip: str):
    if waf_engine.is_ip_blocked(client_ip):
        return {"rule": "blocked_ip", "reason": "IP is on the blocklist", "status": 403}
    if not rate_limiter.allow(client_ip):
        return {"rule": "rate_limit", "reason": "Too many requests from this IP", "status": 429}
    return None

def check_content(request: InspectedRequest, client_ip: str):
    for shield in shield_store.check(request):
        verdict = {"rule": shield.id, "reason": shield.description, "status": 403}
        if shield.state == "active":
            return verdict
        record(client_ip, request.path, verdict, blocked=False)

    result = waf_engine.evaluate(request)
    if not result["allowed"]:
        return {"rule": result["rule"], "reason": result["description"], "status": 403}
    return None

def enforce(verdict, client_ip: str, path: str):
    if verdict is None:
        return None
    blocking = waf_status.blocking
    record(client_ip, path, verdict, blocked=blocking)
    if not blocking:
        return None
    if verdict["rule"] != "blocked_ip":
        maybe_auto_block(client_ip)
    return verdict