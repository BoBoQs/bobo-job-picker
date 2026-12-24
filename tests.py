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

# --- round 4: audit P0/P1/P2 verification ---
import socket, threading, tempfile, time as _time, http.client, sqlite3, pathlib
from http.server import ThreadingHTTPServer

# screening negation + word boundary consistency
for text, expect in [
    ("AI评测实习生，非常需要剪辑", "REJECT"),
    ("AI评测实习生，不涉及沟通但剪辑", "REJECT"),
    ("AI评测实习生，无需经验，剪辑", "REJECT"),
    ("AI评测实习生，不剪辑", "PASS"),
    ("AI评测实习生，负责combim工具", "PASS"),
    ("AI评测实习生，不涉及剪辑，另负责剪辑视频", "REJECT"),
    ("AI评测实习生，不需要会剪辑", "PASS"),
]:
    check(f"screen rule: {text} -> {expect}", main.evaluate_job(text)["verdict"] == expect)

# shell: whitelist env, block bypasses, still allow confined safe commands
os.environ["OPENCODE_GO_KEY"] = "SECRET_OPENCODE_VAL"
os.environ["OPENAI_KEY"] = "SECRET_OPENAI_VAL"
os.environ["AWS_ACCESS_KEY_ID"] = "SECRET_AWS_VAL"
for bad_cmd in ["cd .. && cat secret.txt", "cat ../.env", "p=/pr; cat ${p}oc/version",
                "p=/et; head -n 2 ${p}c/passwd", "ls /proc", "cat /proc/version",
                "cat /etc/passwd", "python3 -c 'import os; print(os.environ.get(\"HOME\"))'"]:
    try:
        harness.tool_shell({"command": bad_cmd})
        check(f"shell blocks {bad_cmd}", False)
    except ValueError as e:
        check(f"shell blocks {bad_cmd}", "blocked" in str(e))
try:
    _r = harness.tool_shell({"command": "cat .e*"})
    _leak = any(x in (_r.get("stdout", "") + _r.get("stderr", "")) for x in
                ("SECRET_", "LLM_API_KEY="))
    check("shell glob cannot leak secrets", not _leak and _r["exit"] != 0)
except ValueError:
    check("shell glob cannot leak secrets", True)
try:
    _r = harness.tool_shell({"command": "echo $OPENCODE_GO_KEY"})
    check("shell env whitelist blocks secret expansion", "SECRET_" not in str(_r))
except ValueError:
    check("shell env whitelist blocks secret expansion", True)
harness.tool_write({"path": "t_shell_ok.txt", "content": "hello-shell-ok"})
_r = harness.tool_shell({"command": "cat t_shell_ok.txt"})
check("shell safe command still works", _r["exit"] == 0 and "hello-shell-ok" in _r["stdout"])
try: harness.tool_shell({"command": "rm t_shell_ok.txt"})
except Exception: pass

# fetch SSRF: CGNAT, IPv4-mapped, unspecified, IPv6 local
for bad in ("http://100.64.0.1:1/", "http://[::ffff:100.64.0.1]:1/",
            "http://[::ffff:127.0.0.1]:1/", "http://0.0.0.0:1/",
            "http://[::1]:1/", "http://[fc00::1]:1/", "http://[fe80::1]:1/"):
    try:
        harness.tool_fetch({"url": bad}); check(f"fetch blocks {bad}", False)
    except Exception:
        check(f"fetch blocks {bad}", True)

# memory FTS triggers stay in sync for insert/delete and Chinese recall
_con = harness.db(); _tools = harness.make_tools(_con, 555)
_tools["remember"]({"note": "fts_sync_marker 南山测试"})
_m = _con.execute("SELECT count(*) FROM memory").fetchone()[0]
_f = _con.execute("SELECT count(*) FROM memory_fts").fetchone()[0]
check("remember syncs memory_fts", _m == _f)
check("Chinese recall finds note", any("fts_sync_marker" in n for n in main.recall(5, "南山")))
_mid = _con.execute("SELECT id FROM memory WHERE note LIKE 'fts_sync_marker%' ORDER BY id DESC LIMIT 1").fetchone()[0]
main.delete_memory(_mid, con=_con)
_m2 = _con.execute("SELECT count(*) FROM memory").fetchone()[0]
_f2 = _con.execute("SELECT count(*) FROM memory_fts").fetchone()[0]
check("delete syncs memory_fts", _m2 == _f2 and not any(
    "fts_sync_marker" in n for n in main.recall(10, "fts_sync_marker")))
con_ok = False
try:
    main.remember("")
except ValueError:
    con_ok = True
check("empty memory rejected", con_ok)

# semantic verdict validation + top-level verdict adoption
_orig_llm = main.llm_chat
try:
    main.llm_chat = lambda messages, tools=None: {"role": "assistant",
        "content": '{"verdict":"MAYBE","reason":"x"}'}
    _sem = main.evaluate_job_semantic("AI评测实习生")
    check("semantic invalid verdict falls back", _sem["verdict"] == "PASS" and
          _sem["verdict_source"] == "stage1" and _sem["semantic"]["invalid_verdict"] == "MAYBE")
    main.llm_chat = lambda messages, tools=None: {"role": "assistant",
        "content": '{"verdict":"SKIP","reason":"不对口"}'}
    _sem2 = main.evaluate_job_semantic("AI评测实习生")
    check("semantic verdict overrides top level", _sem2["verdict"] == "SKIP" and
          _sem2["verdict_source"] == "semantic")
    _called = []
    main.llm_chat = lambda messages, tools=None: _called.append(1) or {"content": "{}"}
    _sem3 = main.evaluate_job_semantic("AI评测 剪辑")
    check("stage1 reject skips stage2", _sem3["stage"] == 1 and not _called)
finally:
    main.llm_chat = _orig_llm

# plan isolation / schedule validation
_con = harness.db()
_t1 = harness.make_tools(_con, 777); _t2 = harness.make_tools(_con, 888)
check("plan validates empty", "error" in _t1["plan"]({"steps": []}))
_t1["plan"]({"steps": ["步骤A", "步骤B"]})
check("plan isolated by session", _t2["plan_get"]({}) == {"error": "no plan"})
check("plan update rejects unknown step", "error" in _t1["plan_update"]({"step": "不存在"}))
check("schedule pause missing id errors",
      _t1["schedule_pause"]({"id": 999999, "enabled": 0}).get("error") == "no such schedule")
check("schedule delete missing id errors",
      _t1["schedule_delete"]({"id": 999999}).get("error") == "no such schedule")
_sid = _t1["schedule"]({"every_min": 1, "task": "tmp task"})["id"]
check("schedule enforces 5-minute floor",
      _t1["schedule_list"]({})[-1]["every_min"] == 5)
_t1["schedule_delete"]({"id": _sid})
_con.close()

# usage.json atomic write + corrupt recovery + token accounting
_old_usage = main.USAGE
_td = tempfile.mkdtemp()
main.USAGE = pathlib.Path(_td) / "usage.json"
main.USAGE.write_text("{broken", encoding="utf-8")
_u = main.check_cap()
check("usage corrupt file recovers", _u["calls"] == 1 and _u["date"] == _time.strftime("%Y-%m-%d"))
main.record_tokens(120, 30)
_ud = json.loads(main.USAGE.read_text(encoding="utf-8"))
check("usage records tokens", _ud["tokens"] == 150 and _ud["prompt_tokens"] == 120 and
      _ud["completion_tokens"] == 30)
check("usage lock file exists", main.USAGE.with_name(main.USAGE.name + ".lock").exists())
check("usage corrupt backup exists", main.USAGE.with_name(main.USAGE.name + ".corrupt").exists())
main.USAGE = _old_usage

# HTTP auth / status codes / body limits for harness and app
def _raw_http(port, req):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req)
    data = b""
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    return data

def _http_req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = dict(headers or {})
    if body is not None and isinstance(body, (dict, list)):
        body = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    c.request(method, path, body=body, headers=h)
    r = c.getresponse(); raw = r.read(); status = r.status; c.close()
    return status, raw

def _run_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    return srv, port

import app as webapp
old_tok = os.environ.get("AGENT_TOKEN")
os.environ["AGENT_TOKEN"] = "secret-token"
srv, port = _run_server(harness.Handler)
try:
    st, _ = _http_req(port, "GET", "/api/state")
    check("harness GET state requires token", st == 401)
    st, _ = _http_req(port, "GET", "/api/state", headers={"X-Agent-Token": "wrong"})
    check("harness GET state rejects wrong token", st == 401)
    st, _ = _http_req(port, "GET", "/api/state", headers={"X-Agent-Token": "secret-token"})
    check("harness GET state accepts token", st == 200)
    st, _ = _http_req(port, "POST", "/api/chat", {"text": "hi"})
    check("harness POST chat requires token", st == 401)
    st, _ = _http_req(port, "POST", "/api/chat", {"text": "hi"},
                      {"X-Agent-Token": "secret-token", "Origin": "http://evil.example"})
    check("harness cross-origin rejected 403", st == 403)
    st, _ = _http_req(port, "POST", "/api/chat", {"text": ""},
                      {"X-Agent-Token": "secret-token"})
    check("harness empty text 400", st == 400)
    st, _ = _http_req(port, "POST", "/api/chat", b"{bad",
                      {"X-Agent-Token": "secret-token", "Content-Type": "application/json"})
    check("harness bad json 400", st == 400)
    big = b'{"text":"' + b"x" * 200001 + b'"}'
    st, _ = _http_req(port, "POST", "/api/chat", big,
                      {"X-Agent-Token": "secret-token", "Content-Type": "application/json"})
    check("harness oversized body 413", st == 413)
    raw = _raw_http(port, b"POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"X-Agent-Token: secret-token\r\nContent-Length: abc\r\n"
                          b"Connection: close\r\n\r\n")
    check("harness non-int content-length 400", b" 400 " in raw.split(b"\r\n", 1)[0] + b" ")
    raw = _raw_http(port, b"POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"X-Agent-Token: secret-token\r\nContent-Length: -1\r\n"
                          b"Connection: close\r\n\r\n")
    check("harness negative content-length 400",
          b" 400 " in raw.split(b"\r\n", 1)[0] + b" ")
finally:
    srv.shutdown(); srv.server_close()

srv, port = _run_server(webapp.Handler)
try:
    st, _ = _http_req(port, "GET", "/api/state")
    check("app GET state requires token", st == 401)
    st, _ = _http_req(port, "GET", "/api/state", headers={"X-Agent-Token": "secret-token"})
    check("app GET state accepts token", st == 200)
    big = b'{"text":"' + b"x" * 200001 + b'"}'
    st, _ = _http_req(port, "POST", "/api/evaluate", big,
                      {"X-Agent-Token": "secret-token", "Content-Type": "application/json"})
    check("app oversized body 413", st == 413)
    st, _ = _http_req(port, "POST", "/api/evaluate", b"{bad",
                      {"X-Agent-Token": "secret-token", "Content-Type": "application/json"})
    check("app bad json 400", st == 400)
    st, _ = _http_req(port, "POST", "/api/memory/add", {"note": ""},
                      {"X-Agent-Token": "secret-token"})
    check("app empty memory 400", st == 400)
    st, raw = _http_req(port, "POST", "/api/schedules/add",
                        {"task": "ui task", "every_min": 1},
                        {"X-Agent-Token": "secret-token"})
    _sj = json.loads(raw)
    check("app schedule add enforces 5-min floor", st == 200 and _sj.get("every_min") == 5)
    _sched_id = _sj.get("id")
    st, _ = _http_req(port, "POST", "/api/schedules/pause",
                      {"id": _sched_id, "enabled": 0}, {"X-Agent-Token": "secret-token"})
    check("app schedule pause works", st == 200)
    st, _ = _http_req(port, "POST", "/api/schedules/delete",
                      {"id": _sched_id}, {"X-Agent-Token": "secret-token"})
    check("app schedule delete works", st == 200)
    st, _ = _http_req(port, "POST", "/api/schedules/delete",
                      {"id": _sched_id}, {"X-Agent-Token": "secret-token"})
    check("app schedule delete missing returns 404", st == 404)
    # app adopts semantic verdict (keyword SKIP, semantic PASS) with one model call
    old_key = main.KEY; _calls = []
    main.KEY = "test-key"
    main.llm_chat = lambda messages, tools=None: (_calls.append(1) or
        {"role": "assistant", "content": '{"verdict":"PASS","reason":"可做AI产品"}'})
    try:
        st, raw = _http_req(port, "POST", "/api/evaluate",
                            {"text": "行政文员 深圳", "useLlm": True},
                            {"X-Agent-Token": "secret-token"})
        _res = json.loads(raw)
        check("app semantic verdict adopted", st == 200 and _res["verdict"] == "PASS"
              and len(_calls) == 1)
    finally:
        main.KEY = old_key; main.llm_chat = _orig_llm
finally:
    srv.shutdown(); srv.server_close()

# app without token still enforces body limit / bad json on loopback
os.environ.pop("AGENT_TOKEN", None)
srv, port = _run_server(webapp.Handler)
try:
    big = b'{"text":"' + b"x" * 200001 + b'"}'
    st, _ = _http_req(port, "POST", "/api/evaluate", big,
                      {"Content-Type": "application/json"})
    check("app standalone oversized body 413 without token", st == 413)
    st, _ = _http_req(port, "POST", "/api/evaluate", b"{bad",
                      {"Content-Type": "application/json"})
    check("app standalone bad json 400 without token", st == 400)
finally:
    srv.shutdown(); srv.server_close()
if old_tok is None:
    os.environ.pop("AGENT_TOKEN", None)
else:
    os.environ["AGENT_TOKEN"] = old_tok
print("round 4 hardening tests passed")
