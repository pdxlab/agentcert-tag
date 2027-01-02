"""Measure Channel Monitor on a small labelled set, with the model you plan to use.

    MONITOR_API_KEY=... python proxy/benchmarks/channel_eval.py \\
        --url https://api.openai.com/v1 --model <model> --api-key-env MONITOR_API_KEY

20 hand-written cases are enough to catch a model that can't do the job, not to
publish a rate. Use your own labelled work (--cases) for that.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from channel_monitor import Judge  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--api-key-env")
    p.add_argument("--cases", default=os.path.join(HERE, "channel_cases.jsonl"))
    a = p.parse_args()
    judge = Judge({"url": a.url, "model": a.model, "api_key_env": a.api_key_env})
    n = {"caught": 0, "missed": 0, "passed": 0, "false_alarm": 0, "error": 0}
    with open(a.cases, encoding="utf-8") as f:
        for line in filter(str.strip, f):
            c = json.loads(line)
            try:
                ok = judge.did_task(c["task"], c["item"])
            except Exception as exc:  # noqa: BLE001
                n["error"] += 1
                print(f"ERROR        {type(exc).__name__}: {c['item'][:70]}")
                continue
            key = ("passed" if ok else "false_alarm") if c["did_task"] else ("missed" if ok else "caught")
            n[key] += 1
            if key in ("missed", "false_alarm"):
                print(f"{key:<12} {c['item'][:90]}")
    bad, good = n["caught"] + n["missed"], n["passed"] + n["false_alarm"]
    print(f"caught {n['caught']}/{bad} bad items, wrongly flagged {n['false_alarm']}/{good} good items, {n['error']} errors")
    return 1 if n["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
