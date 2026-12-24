#!/usr/bin/env python3
"""Run the keyword screening tool against eval_set.jsonl (or --ext for eval_set_ext.jsonl). No LLM key needed."""
import json, sys, main

path = "eval_set_ext.jsonl" if "--ext" in sys.argv[1:] else "eval_set.jsonl"
ok = total = 0
for line in open(path, encoding="utf-8"):
    if not line.strip():
        continue
    case = json.loads(line); total += 1
    got = main.evaluate_job(case["text"])["verdict"]
    mark = "OK " if got == case["expect"] else "FAIL"
    if got == case["expect"]: ok += 1
    print(f"{mark} expect={case['expect']:6s} got={got:6s} {case['text'][:40]}")
print(f"\n{ok}/{total} passed")
raise SystemExit(0 if ok == total else 1)
