#!/usr/bin/env python3
"""Unit tests, no network, no key. Run: python3 tests.py"""
import json, os, sys, tempfile
os.chdir(tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main, harness

def check(name, cond):
    print(("OK  " if cond else "FAIL"), name)
    if not cond: raise SystemExit(1)

check("screen PASS", main.evaluate_job("AI评测实习生")["verdict"] == "PASS")
check("screen REJECT wins", main.evaluate_job("AI评测 负责剪辑")["verdict"] == "REJECT")
check("screen SKIP", main.evaluate_job("行政文员")["verdict"] == "SKIP")
check("env base url read", "chat/completions" in main.API)
try:
    harness.safe_path("../etc/passwd"); check("safe_path blocks escape", False)
except ValueError:
    check("safe_path blocks escape", True)
for bad in ("file:///etc/passwd", "http://127.0.0.1:8765/", "http://169.254.169.254/"):
    try:
        harness.tool_fetch({"url": bad}); check(f"fetch blocks {bad}", False)
    except Exception:
        check(f"fetch blocks {bad}", True)
con = harness.db(); tools = harness.make_tools(con)
check("db evaluate", tools["evaluate_job"]({"text": "智能体运营"})["verdict"] == "PASS")
tools["remember"]({"note": "测试记忆"})
check("db recall", "测试记忆" in tools["recall"]({"n": 5}))
print("all tests passed")
