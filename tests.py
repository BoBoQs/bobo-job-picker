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

# --- round 2: protocol / guard / negation ---
import harness, json as _json
try:
    harness.tool_shell({"command": "cat ../.env"}); check("shell blocks ../.env", False)
except ValueError:
    check("shell blocks ../.env", True)
check("negation not rejected", main.evaluate_job("AI评测实习生，不涉及剪辑")["verdict"] == "PASS")
check("reagent not agent", main.evaluate_job("reagent sales")["verdict"] == "SKIP")
# multi-turn: mock llm, first turn tool call, second turn replay must keep order+ids
_calls = []
def fake_llm(messages, tools=None):
    _calls.append([dict(m) for m in messages])
    if len(_calls) == 1:
        return {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function",
             "function": {"name": "remember", "arguments": '{"note": "喜欢深圳"}'}}]}
    return {"role": "assistant", "content": "记好了"}
_orig = harness.agent.llm_chat
harness.agent.llm_chat = fake_llm
con = harness.db()
sid = con.execute("INSERT INTO sessions(ts,title) VALUES(0,'t')").lastrowid; con.commit()
harness.chat(con, sid, "记住我喜欢深圳")
harness.chat(con, sid, "我喜欢哪")
harness.agent.llm_chat = _orig
roles = [m["role"] for m in _calls[-1]]
check("replay order user-assistant-tool-assistant-user",
      roles[-5:] == ["user", "assistant", "tool", "assistant", "user"])
check("replay tool_call_id kept",
      any(m.get("tool_call_id") == "call_1" for m in _calls[-1]))
con.close()
