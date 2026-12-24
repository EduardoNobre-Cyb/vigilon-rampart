import os
import json
import sys
from pathlib import Path

import requests

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
from waf.checks import Site, load_checks, worked

FOLDER = PROJECT /  f"demo_{os.environ.get('SITE', 'shop')}"
ADDRESS = os.environ.get("RAMPART_SITE", "http://127.0.0.1:8000")
WAF_API = os.environ.get("RAMPART_API", "http://127.0.0.1:5001") + "/api/waf"
API = WAF_API + "/shields"
HEADERS = {"X-WAF-Token": os.environ.get("WAF_API_TOKEN", ""), "X-Vigilon-User": "rampart_demo.py"}
EXPECTED = {"": "should be blocked by a shield", "--open": "should work", "--fixed": "should do nothing"}


def check(option: str = "") -> int:
    checks = load_checks(FOLDER / "checks.json")
    site = Site(ADDRESS, checks.get("accounts", {}))
    passed, total = 0, len(checks["attacks"]) + len(checks["normal"])

    print(f"ATTACKS ({EXPECTED[option]})")
    for attack in checks["attacks"]:
        answer = site.send(attack)
        rule = answer.headers.get("X-WAF-Rule", "-")
        if option == "--open":
            good = worked(attack, answer)
        elif option == "--fixed":
            good = not worked(attack, answer) and rule == "-"   # a rule name would mean Rampart did the work
        else:
            good = answer.status == 403 and rule.startswith("shield-")
        passed += good
        print(f"  {'PASS' if good else 'FAIL'}  {answer.status}  {rule:<16} {attack['name']}")

    print("NORMAL USE (should work)")
    for normal in checks["normal"]:
        answer = site.send(normal)
        good = worked(normal, answer)
        passed += good
        print(f"  {'PASS' if good else 'FAIL'}  {answer.status}  {answer.headers.get('X-WAF-Rule', '-'):<16} {normal['name']}")
    print(f"\n{passed} passed, {total - passed} failed")
    return 0 if passed == total else 1


def api(method: str, url: str, data=None) -> dict:
    answer = requests.request(method, url, json=data, headers=HEADERS, timeout=30)
    if not answer.ok:
        sys.exit(f"Rampart said {answer.status_code}: {answer.text.strip()}")
    return answer.json()


def load() -> int:
    if api("GET", API)["shields"]:
        sys.exit("There are already shields. Nothing was loaded.")
    for shield in json.loads((FOLDER / "shields.json").read_text(encoding="utf-8")):
        saved = api("POST", API, shield)["shield"]
        print(saved["id"], saved["state"], saved["flaw"], saved["match"]["route"])
    return 0


def set_state(state: str) -> int:
    for shield in api("GET", API)["shields"]:
        saved = api("PATCH", f"{API}/{shield['id']}", {"state": state})["shield"]
        print(saved["id"], saved["state"])
    return 0


if __name__ == "__main__":
    command = sys.argv[1:]
    if command == ["load"]:
        sys.exit(load())
    if len(command) == 2 and command[0] == "mode":
        print("Rampart is now in mode:", api("POST", WAF_API + "/mode", {"mode": command[1]})["mode"])
        sys.exit(0)
    if len(command) == 2 and command[0] == "state":
        sys.exit(set_state(command[1]))
    if command[:1] == ["check"] and len(command) <= 2 and "".join(command[1:]) in EXPECTED:
        sys.exit(check(*command[1:]))
    sys.exit(__doc__)