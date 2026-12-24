import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from waf.checks import as_request
from waf.shields import Shield


MIN_FLAWS_FOUND = 10
MAX_FALSE_ALARMS = 1
MIN_GOOD_SHIELDS = 9


def build_shield(answer: dict, expected: dict) -> Shield:
    kind = answer["allow_type"]
    allow = {"type": kind}
    if kind == "one_of":
        allow["values"] = answer["values"]
    else:
        allow["max_length"] = answer["max_length"]
    if kind == "charset":
        allow.update(sets=answer["sets"], extra=answer["extra"])
    return Shield({"flaw": answer["flaw"], "allow": allow, "match": {"method": expected["method"], "route": expected["route"], "where": answer["where"], "param": answer["param"]}})

def shield_problem(answer: dict, expected: dict) -> str:
    try:
        shield = build_shield(answer, expected)
    except (ValueError, KeyError, TypeError) as exc:
        return f"Rampart refuses it: {exc}"
    if not all(shield.violated_by(as_request(a)) for a in expected["attacks"]):
        return "it doesn't stop every attack"
    if any(shield.violated_by(as_request(n)) for n in expected["normal"]):
        return "it blocks normal visitors"
    return ""

def judge(row: dict, expected: dict) -> tuple:
    try:
        answer = json.loads(row["answer"])
        vulnerable = answer["vulnerable"] and answer["flaw"] != "none"
    except (ValueError, KeyError, TypeError):
        return False, False, False, "unreadable answer"
    if expected["flaw"] is None:
        return False, vulnerable, False, f"called safe code {answer['flaw']}" if vulnerable else ""
    if not vulnerable or answer["flaw"] != expected["flaw"]:
        return False, False, False, f"said {answer['flaw'] if vulnerable else 'safe'}, but it's {expected['flaw']}"
    problem = shield_problem(answer, expected)
    return True, False, not problem, problem and f"right flaw, bad shield: {problem}"

def main(show_wrong: bool):
    answers = json.loads((HERE / "answers.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (HERE / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    by_model = defaultdict(list)
    for row in rows:
        by_model[row["model"]].append(row)

    print(f"{'Model':<24}{'Flaws found':>12}{'False alarms':>14}{'Good shields':>14}{'Unreadable':>12}{'Typical time':>14} Result")
    passed = []
    for model, model_rows in by_model.items():
        judged = [judge(r, answers[r["function"]]) for r in model_rows]
        found, alarms, good = (sum(j[i] for j in judged) for i in range(3))
        unreadable = sum(j[3] == "unreadable answer" for j in judged)
        seconds = statistics.median(r["seconds"] for r in model_rows)
        complete = len(model_rows) == 24
        ok = complete and not unreadable and found >= MIN_FLAWS_FOUND and alarms <= MAX_FALSE_ALARMS and good >= MIN_GOOD_SHIELDS
        if ok:
            passed.append((seconds, model))
        result = "PASS" if ok else "fail" if complete else f"only {len(model_rows)} of 24 answers"
        print(f"{model:<24}{found:>9}/12{alarms:>11}/12{good:>11}/12{unreadable:>12}{seconds:>12.0f} s  {result}")
        if show_wrong:
            for row, (_, _, _, problem) in zip(model_rows, judged):
                if problem:
                    print(f"   {row['function']} try {row['try']}: {problem}")
    print(f"\nPick: {min(passed)[1]} (the fastest one that passed)" if passed else "\nNo model has passed yet.")


if __name__ == "__main__":
    main("--wrong" in sys.argv[1:])