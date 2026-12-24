import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLLAMA = "http://127.0.0.1:11434"
MODELS = ["qwen2.5-coder:3b", "qwen2.5-coder:7b", "deepseek-coder-v2:16b"]
TRIES = 3
RESULTS = HERE / "results.jsonl"

TEXT = {"type": "string", "maxLength": 300}

ANSWER = {
    "type": "object",
    "properties": {
        "reason": TEXT,
        "vulnerable": {"type": "boolean"},
        "flaw": {"enum": ["sql_injection", "path_traversal", "xss", "command_injection", "none"]},
        "param": TEXT,
        "where": {"enum": ["query", "form", "json", "path", "none"]},
        "allow_type": {"enum": ["integer", "filename", "one_of", "charset", "none"]},
        "sets": {"type": "array", "items": {"enum": ["letters", "digits", "space"]}, "maxItems": 3},
        "extra": {"type": "string", "maxLength": 40},
        "values": {"type": "array", "items": {"type": "string", "maxLength": 60}, "maxItems": 10},
        "max_length": {"type": "integer"},
    },
}
ANSWER["required"] = list(ANSWER["properties"])


def ollama(path: str, data=None) -> dict:
    body = json.dumps(data).encode() if data else None
    request = urllib.request.Request(OLLAMA + path, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=3600) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as exc:
        sys.exit(f"Ollama said: {exc.read().decode()}")
    except urllib.error.URLError:
        sys.exit("Ollama isn't running. Start it in another terminal: ollama serve")


def already_done() -> set:
    if not RESULTS.exists():
        return set()
    rows = [json.loads(line) for line in RESULTS.read_text(encoding="utf-8").splitlines()]
    return {(r["model"], r["function"], r["try"]) for r in rows}


def main(models: list):
    installed = {m["name"]: m["digest"][:12] for m in ollama("/api/tags")["models"]}
    missing = [m for m in models if m not in installed]
    if missing:
        sys.exit("Not installed: " + ", ".join(missing) + ". Use: ollama pull <name>")

    prompt = (HERE / "prompt.txt").read_text(encoding="utf-8")
    functions = sorted((HERE / "functions").glob("*.py"))
    done = already_done()
    for model in models:
        ollama("/api/generate", {"model": model, "keep_alive": "1h"})   # load it first, so loading isn't in the times
        for number in range(1, TRIES + 1):
            for file in functions:
                if (model, file.stem, number) in done:
                    continue
                started = time.time()
                reply = ollama("/api/generate", {
                    "model": model, "prompt": prompt + file.read_text(encoding="utf-8"), "format": ANSWER,
                    "stream": False, "keep_alive": "1h",
                    "options": {"temperature": 0.2, "seed": number, "num_ctx": 4096, "num_predict": 500},
                })
                row = {"model": model, "digest": installed[model], "function": file.stem, "try": number,
                       "seconds": round(time.time() - started, 1), "answer": reply["response"]}
                with RESULTS.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                print(f"{model:<24} {file.stem:<9} try {number}  {row['seconds']:>6} s", flush=True)
        ollama("/api/generate", {"model": model, "keep_alive": 0})      # free the memory for the next model


if __name__ == "__main__":
    main(sys.argv[1:] or MODELS)
