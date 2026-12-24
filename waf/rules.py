from datetime import datetime, timezone

from waf.inspected import InspectedRequest
from waf.waf import WAFRule


class SuspiciousPathRule(WAFRule):
    ANYWHERE = ["../", "..\\", "<script", "</script", "union select", "union all select"]
    URL_ONLY = ["wget http", "curl http", "/etc/passwd"]

    def __init__(self):
        super().__init__(
            name="suspicious_path",
            description="Blocked suspicious content",
            action="block"
        )

    def matches(self, request: InspectedRequest) -> bool:
        return (any(token in request.url_text for token in self.URL_ONLY) or any(token in request.all_text for token in self.ANYWHERE))


class MalformedHeaderRule(WAFRule):
    READABLE_TYPES = {"", "application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}

    def __init__(self):
        super().__init__(
            name="malformed_headers",
            description="Blocked malformed or unreadable request",
            action="block"
        )

    def matches(self, request: InspectedRequest) -> bool:
        if not request.headers.get("User-Agent") and request.method in {"POST", "PUT", "PATCH"}:
            return True
        if not request.body:
            return False
        if request.body_error:
            return True
        is_json = request.content_type.endswith(("application/json", "+json"))
        return not is_json and request.content_type not in self.READABLE_TYPES


class SuspiciousMethodRule(WAFRule):
    def __init__(self):
        super().__init__(
            name="suspicious_method",
            description="Blocked disallowed HTTP method",
            action="block"
        )

    def matches(self, request: InspectedRequest) -> bool:
        return request.method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


class CustomPatternRule(WAFRule):
    def __init__(self, name: str, description: str, patterns, created_by: str = "unknown", created_at: str = None):
        super().__init__(name=name, description=description, action="block")
        self.patterns = [p.strip().lower() for p in patterns if p.strip()]
        self.custom = True
        self.created_by = created_by
        self.created_at = created_at or datetime.now(timezone.utc).isoformat()

    def matches(self, request: InspectedRequest) -> bool:
        return any(pattern in request.all_text for pattern in self.patterns)

    def to_dict(self):
        data = super().to_dict()
        data["patterns"] = self.patterns
        return data