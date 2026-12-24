import json
import os
import re
import threading
import unicodedata
from typing import Dict, List, Optional

from waf.inspected import InspectedRequest
from waf.waf import utc_now_iso

FLAWS = {"sql_injection", "path_traversal", "xss", "command_injection"}
METHODS = {"ANY", "GET", "POST", "PUT", "PATCH", "DELETE"}
PLACES = {"any", "query", "form", "json", "path"}
MAX_LENGTH = 500

NEXT_STATES = {
    "proposed": {"tested", "rejected"},
    "tested": {"monitor", "active", "rejected"},
    "monitor": {"active", "retired", "rejected"},
    "active": {"monitor", "retired"},
    "retired": {"tested"},
    "rejected": set(),
}

CHARACTER_SETS = {"letters", "digits", "space"}
ROUTE_PART = re.compile(r"<(?:(path):)?([A-Za-z_][A-Za-z0-9_]*)>")


def need(condition, message: str):
    if not condition:
        raise ValueError(message)

def only_keys(data, required: set, optional: set, label: str):
    need(isinstance(data, dict), f"{label} must be an object")
    missing, extra = required - set(data), set(data) - required - optional
    need(not missing, f"{label} is missing: {', '.join(sorted(missing))}")
    need(not extra, f"{label} has unknown fields: {', '.join(sorted(extra))}")


class Constraint:
    def __init__(self, data: Dict):
        need(isinstance(data, dict), "allow must be an object")
        self.type = data.get("type")
        if self.type == "one_of":
            only_keys(data, {"type", "values"}, set(), "allow")
            values = data["values"]
            need(isinstance(values, list) and 0 < len(values) <= 100, "values must be a list of 1 to 100 items")
            need(all(isinstance(v, str) and len(v) <= MAX_LENGTH for v in values), "values must be short texts")
            self.data = {"type": "one_of", "values": values}
            return

        need(self.type in ("integer", "charset", "filename"), "type must be integer, one_of, charset or filename")
        only_keys(data, {"type", "max_length"}, {"sets", "extra"} if self.type == "charset" else set(), "allow")
        length = data["max_length"]
        need(type(length) is int and 1 <= length <= MAX_LENGTH, f"max_length must be 1 to {MAX_LENGTH}")
        self.data = {"type": self.type, "max_length": length}

        if self.type == "integer":
            self.regex = re.compile(r"-?[0-9]{1,%d}" % length)
        elif self.type == "filename":
            self.regex = re.compile(r"(?=.{1,%d}\Z)[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*" % length)
        else:
            sets, extra = data.get("sets", []), data.get("extra", "")
            need(isinstance(sets, list) and all(isinstance(s, str) and s in CHARACTER_SETS for s in sets), "sets can contain letters, digits and space")
            need(isinstance(extra, str) and len(extra) <= 40, "extra must be at most 40 characters")
            need(sets or extra, "charset needs sets or extra")
            self.data.update(sets=sets, extra=extra)

    def accepts(self, value: str) -> bool:
        if self.type == "one_of":
            return value in self.data["values"]
        if self.type == "charset":
            value = unicodedata.normalize("NFC", value)
            return len(value) <= self.data["max_length"] and all(self._allowed(char) for char in value)
        return self.regex.fullmatch(value) is not None

    def _allowed(self, char: str) -> bool:
        sets = self.data["sets"]
        return (char in self.data["extra"] or ("letters" in sets and char.isalpha()) or ("digits" in sets and char in "0123456789") or ("space" in sets and char == " "))

def tidy_path(path: str) -> str:
    return "/" + "/".join(part for part in path.split("/") if part)

def route_regex(route: str):
    pattern, position = "", 0
    for part in ROUTE_PART.finditer(route):
        pattern += re.escape(route[position:part.start()])
        pattern += f"(?P<{part.group(2)}>{'.+' if part.group(1) else '[^/]+'})"
        position = part.end()
    return re.compile(pattern + re.escape(route[position:]), re.DOTALL)


class Shield:
    def __init__(self, data: Dict):
        only_keys(data, {"flaw", "match", "allow"}, {"id", "source", "state", "created_by", "created_at", "updated_at"}, "shield")
        need(data["flaw"] in FLAWS, f"flaw must be one of: {', '.join(sorted(FLAWS))}")
        self.flaw = data["flaw"]

        match = data["match"]
        only_keys(match, {"method", "route", "where", "param"}, set(), "match")
        need(all(isinstance(v, str) and 0 < len(v) <= 200 for v in match.values()), "match values must be short texts")
        need(match["method"] in METHODS, f"method must be one of: {', '.join(sorted(METHODS))}")
        need(match["where"] in PLACES, f"method must be one of: {', '.join(sorted(PLACES))}")
        need(match["route"].startswith("/"), "route must start with /")
        self.match = dict(match)
        try:
            self.route = route_regex(tidy_path(match["route"]))
        except re.error:
            raise ValueError("route uses the same name twice")
        if match["where"] == "path":
            need(match["param"] in self.route.groupindex, "param must be one of the <names> in the route")

        self.allow = Constraint(data["allow"])

        source = data.get("source") or {}
        only_keys(source, set(), {"file", "line", "code_hash"}, "source")
        self.source = source
        self.id = data.get("id")
        self.state = data.get("state", "proposed")
        need(self.state in NEXT_STATES, "unknown state")
        self.created_by = data.get("created_by", "unknown")
        self.created_at = data.get("created_at") or utc_now_iso()
        self.updated_at = data.get("updated_at") or self.created_at

    @property
    def description(self) -> str:
        return f"Shield for {self.flaw.replace('_', ' ')}: {self.match['param']} in {self.match['method']} {self.match['route']}"

    def violated_by(self, request: InspectedRequest) -> bool:
        method = "GET" if request.method == "HEAD" else request.method
        if self.match["method"] not in ("ANY", method):
            return False
        found = self.route.fullmatch(tidy_path(request.path))
        if found is None:
            return False

        where, name = self.match["where"], self.match["param"]
        if where == "path":
            return not self.allow.accepts(found.group(name))
        for param in request.params:
            if param.where == "file" or where not in ("any", param.where):
                continue
            if param.name == name and not self.allow.accepts(param.value):
                return True
            if param.where == "json" and param.name.startswith(name + "."):
                return True

        return False

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "flaw": self.flaw,
            "source": self.source,
            "match": self.match,
            "allow": self.allow.data,
            "state": self.state,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

class ShieldStore:
    def __init__(self, path: str):
        self.path = path
        self.shields: List[Shield] = []
        self._lock = threading.Lock()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.shields = [Shield(item) for item in json.load(fh)]

    def _save(self, shields: List[Shield]):
        tmp_path = self.path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump([s.to_dict() for s in shields], fh, indent=2)
        os.replace(tmp_path, self.path)

    def get(self, shield_id: str) -> Optional[Shield]:
        return next((s for s in self.shields if s.id == shield_id), None)

    def add(self, data: Dict, created_by: str) -> Shield:
        only_keys(data, {"flaw", "match", "allow"}, {"source"}, "shield")
        shield = Shield({**data, "state": "proposed", "created_by": created_by})
        with self._lock:
            highest = max((int(s.id.rsplit("-", 1)[1]) for s in self.shields), default=0)
            shield.id = f"shield-{highest + 1:04d}"
            shields = self.shields + [shield]
            self._save(shields)
            self.shields = shields
        return shield

    def set_state(self, shield_id: str, state: str) -> Shield:
        with self._lock:
            shield = self.get(shield_id)
            if shield is None:
                raise KeyError(shield_id)
            need(isinstance(state, str) and state in NEXT_STATES[shield.state],
                 f"A {shield.state} shield can only become: {', '.join(sorted(NEXT_STATES[shield.state])) or 'nothing'}")
            shield.state = state
            shield.updated_at = utc_now_iso()
            self._save(self.shields)
        return shield

    def check(self, request: InspectedRequest) -> List[Shield]:
        """Every working shield this request breaks, active ones first."""
        broken = [s for s in self.shields if s.state in ("active", "monitor") and s.violated_by(request)]
        return sorted(broken, key=lambda s: s.state != "active")
