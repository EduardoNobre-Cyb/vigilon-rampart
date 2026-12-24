import json
import sys
import time
from pathlib import Path
from run import MODELS, TRIES, ollama

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results_shield.jsonl"

SHIELD = {
    "type": "object",
    "properties": {
        "examples": {"type": "array", "items": {"type": "string", "maxLength": 60}, "minItems": 3, "maxItems": 3},
        "allow_type": {"enum": ["integer", "filename", "one_of", "charset"]},
        "sets": {"type": "array", "items": {"enum": ["letters", "digits", "space"]}, "maxItems": 3},
        "extra": {"type": "string", "maxLength": 40},
        "values": {"type": "array", "items": {"type": "string", "maxLength": 60}, "maxItems": 10},
        "max_length": {"type": "integer", "minimum": 1, "maximum": 500},
    },
}
SHIELD["required"] = list(SHIELD["properties"])


def question(prompt: str, name: str, finding: dict) -> str:
    code = (HERE / "functions" / f"{name}.py").read_text(encoding="utf-8")
    return (prompt + f"Flaw: {finding['flaw']}\n"
            f"Dangerous value: {finding['param']}, sent in {finding['where']}\n\n"
            f"The function:\n{code}")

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

    prompt = (HERE / "prompt_shield.txt").read_text(encoding="utf-8")
    answers = json.loads((HERE / "answers.json").read_text(encoding="utf-8"))
    flawed = sorted(name for name, key in answers.items() if key["flaw"])
    done = already_done()
    for model in models:
        ollama("/api/generate", {"model": model, "keep_alive": "1h"})
        for number in range(1, TRIES + 1):
            for name in flawed:
                if (model, name, number) in done:
                    continue
                started = time.time()
                reply = ollama("/api/generate", {
                    "model": model, "prompt": question(prompt, name, answers[name]),
                    "format": SHIELD,
                    "stream": False, "keep_alive": "1h",
                    "options": {"temperature": 0.2, "seed": number, "num_ctx": 4096, "num_predict": 500},
                })
                row = {"model": model, "digest": installed[model], "function": name, "try": number, "seconds": round(time.time() - started, 1), "answer": reply["response"]}
                with RESULTS.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                print(f"{model:<24} {name:<9} try {number}  {row['seconds']:>6} s", flush=True)
        ollama("/api/generate", {"model": model, "keep_alive": 0})

if __name__ == "__main__":
    main(sys.argv[1:] or MODELS)