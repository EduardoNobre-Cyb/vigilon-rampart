import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from score import shield_problem

HERE = Path(__file__).resolve().parent

MIN_GOOD_SHIELDS = 9
ANSWERS_PER_MODEL = 12

def judge(row: dict, finding: dict) -> str:
    try:
        answer = json.loads(row["answer"])
        answer.update(flaw=finding["flaw"], param=finding["param"], where=finding["where"])
    except (ValueError, AttributeError):
        return "unreadable answer"
    return shield_problem(answer, finding)

def main(show_wrong: bool):
    answers = json.loads((HERE / "answers.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (HERE / "results_shield.jsonl").read_text(encoding="utf-8").splitlines()]
    by_model = defaultdict(list)
    for row in rows:
        by_model[row["model"]].append(row)

    print(f"{'Model':<24}{'Good shields':>13}{'Refused':>9}{'Miss attacks':>14}{'Block normal':>14}{'Unreadable':>12}{'Typical time':>14} Result")
    passed = []
    for model, model_rows in by_model.items():
        problems = [judge(r, answers[r["function"]]) for r in model_rows]
        good = problems.count("")
        refused = sum(p.startswith("Rampart refuses") for p in problems)
        misses = problems.count("it doesn't stop every attack")
        blocks = problems.count("it blocks normal visitors")
        unreadable = problems.count("unreadable answer")
        seconds = statistics.median(r["seconds"] for r in model_rows)
        complete = len(model_rows) == ANSWERS_PER_MODEL
        ok = complete and not unreadable and good >= MIN_GOOD_SHIELDS
        if ok:
            passed.append((seconds, model))
        result = "PASS" if ok else "fail" if complete else f"only {len(model_rows)} of {ANSWERS_PER_MODEL} answers"
        print(f"{model:<24}{good:>10}/12{refused:>9}{misses:>14}{blocks:>14}{unreadable:>12}{seconds:>12.0f} s  {result}")
        if show_wrong:
            for row, problem in zip(model_rows, problems):
                if problem:
                    examples = json.loads(row["answer"]).get("examples") if problem != "unreadable answer" else None
                    print(f"   {row['function']} try {row['try']}: {problem}  (its examples: {examples})")
    print(f"\nPick: {min(passed)[1]} (the fastest one that passed)" if passed else "\nNo model has passed yet.")


if __name__ == "__main__":
    main("--wrong" in sys.argv[1:])