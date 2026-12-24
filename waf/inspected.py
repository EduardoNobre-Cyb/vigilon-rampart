import json
import re
from typing import List, NamedTuple
from urllib.parse import unquote_plus

from werkzeug.exceptions import HTTPException

JSON_TYPES = ("application/json", "+json")
SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
WHITESPACE = re.compile(r"\s+")


class Param(NamedTuple):
    where: str
    name: str
    value: str


def decode_fully(text: str, rounds: int = 3) -> str:
    for _ in range(rounds):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text

def searchable(text: str) -> str:
    decoded = decode_fully(text)
    squeezed = WHITESPACE.sub(" ", SQL_COMMENT.sub(" ", decoded))
    return "\n".join((text, decoded, squeezed)).lower()

def flatten_json(pairs_or_value, name: str = "") -> List[Param]:
    value = pairs_or_value
    if isinstance(value, JsonObject):
        found = []
        for key, child in value.pairs:
            found.extend(flatten_json(child, f"{name}.{key}" if name else key))
        return found
    if isinstance(value, list):
        return [param for child in value for param in flatten_json(child, name)]
    if value is None:
        return [Param("json", name, "")]
    return [Param("json", name, value if isinstance(value, str) else json.dumps(value))]

class JsonObject:
    def __init__(self, pairs):
        self.pairs = pairs

class InspectedRequest:
    def __init__(self, request):
        self.method = request.method.upper()
        self.path = request.path
        self.query_string = request.query_string
        self.headers = request.headers
        self.body = request.get_data(cache=True)
        self.content_type = request.mimetype
        self.body_error = None

        self.params: List[Param] = [Param("query", k, v) for k, v in request.args.items(multi=True)]
        self._read_body(request)
        self.url_text = searchable(f"{self.path}\n{self.query_string.decode('utf-8', errors='replace')}")
        self._all_text = None

    def _read_body(self, request):
        if not self.body:
            return
        if self.headers.get("Content-Encoding", "identity").lower() != "identity":
            self.body_error = "compressed request body"
            return
        if self.content_type in ("application/x-www-form-urlencoded", "multipart/form-data"):
            try:
                self.params += [Param("form", k, v) for k, v in request.form.items(multi=True)]
                self.params += [Param("file", k, f.filename or "") for k, f in request.files.items(multi=True)]
            except (HTTPException, ValueError):
                self.body_error = "form that can't be read"
            return
        says_json = self.content_type.endswith(JSON_TYPES)
        if says_json or self.body.lstrip()[:1] in (b"{", b"["):
            try:
                data = json.loads(self.body, object_pairs_hook=JsonObject)
                self.params += flatten_json(data)
            except (ValueError, RecursionError):
                if says_json:
                    self.body_error = "JSON that can't be read"

    @property
    def all_text(self) -> str: 
        if self._all_text is None:
            parts = [self.url_text]
            parts += [searchable(f"{p.name}\n{p.value}") for p in self.params if p.where != "query"]
            if self.body and not any(p.where != "query" for p in self.params):
                parts.append(searchable(self.body.decode("utf-8", errors="replace")))
            self._all_text = "\n".join(parts)
        return self._all_text
