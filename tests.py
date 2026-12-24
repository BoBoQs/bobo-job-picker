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
_injected_env_keys = ("OPENCODE_GO_KEY", "OPENAI_KEY", "AWS_ACCESS_KEY_ID")
_saved_injected_env = {k: os.environ.get(k) for k in _injected_env_keys}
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
check("usage corrupt backup exists",
      any(main.USAGE.parent.glob(main.USAGE.name + ".corrupt.*")))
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

# --- round 6: audit6 P1/P2 regression coverage ---
import ssl, subprocess

# P1-1 / P2-6: symlink recursion, combined/long option bypasses, tail -f
_old_work = harness.WORK
_tmpw = pathlib.Path(tempfile.mkdtemp(prefix="shell-sym-"))
_work = _tmpw / "work"; _work.mkdir()
_out = _tmpw / "outside"; _out.mkdir()
(_out / "dummy.txt").write_text("DUMMY_OUTSIDE_TOKEN_12345", encoding="utf-8")
(_out / ".env").write_text("LLM_API_KEY=DUMMY_ENV_KEY_999", encoding="utf-8")
(_work / "sub").mkdir()
os.symlink(_out / "dummy.txt", _work / "sub" / "lnk.txt")
os.symlink(_out, _work / "sub" / "dir_lnk")
(_work / "plain.txt").write_text("hello safe", encoding="utf-8")
harness.WORK = _work
try:
    for bad_cmd in (
        "grep -R DUMMY .", "grep -iR DUMMY .", "grep -r DUMMY .",
        "grep --dereference-rec DUMMY .", "grep --deref DUMMY .",
        "grep --directories=recurse DUMMY .",
        "cp -RL sub copied", "cp -rL sub copied2", "cp -R sub copied3",
        "cp --recursive --dereference sub out_cp_long", "cp --deref sub out4",
        "tail -f sub/lnk.txt", "tail -F sub/lnk.txt",
        "tail --follow=name sub/lnk.txt",
    ):
        try:
            harness.tool_shell({"command": bad_cmd})
            check(f"shell blocks {bad_cmd}", False)
        except ValueError as e:
            check(f"shell blocks {bad_cmd}", "blocked" in str(e))
    leaked_files = [p for p in _work.rglob("*")
                    if p.is_file() and not p.is_symlink()
                    and "DUMMY_OUTSIDE" in p.read_text(errors="ignore")]
    check("shell symlink recursion leaves no copied leak", not leaked_files)
    _r = harness.tool_shell({"command": "grep hello plain.txt"})
    check("shell safe non-recursive grep still works",
          _r["exit"] == 0 and "hello safe" in _r["stdout"])
    _r = harness.tool_shell({"command": "tail -n 1 plain.txt"})
    check("shell safe tail still works",
          _r["exit"] == 0 and "hello safe" in _r["stdout"])
finally:
    harness.WORK = _old_work

# P2-5: IPv4-mapped DNS family normalization + TLS failure closes raw socket
_orig_gai = harness.socket.getaddrinfo
harness.socket.getaddrinfo = lambda host, port, type=0: [
    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:93.184.216.34", port, 0, 0))]
try:
    _fam, _ip, _port = harness._resolve_safe("example.com", 443)
    check("fetch normalizes IPv4-mapped family",
          _fam == socket.AF_INET and str(_ip) == "93.184.216.34")
finally:
    harness.socket.getaddrinfo = _orig_gai

class _FakeSock:
    def __init__(self): self.closed = False
    def settimeout(self, t): pass
    def connect(self, addr): pass
    def close(self): self.closed = True

class _BadCtx:
    def wrap_socket(self, raw, server_hostname=None):
        raise ssl.SSLError("handshake failed")

_fs = _FakeSock()
_orig_sock_factory = harness.socket.socket
_orig_ctx_factory = harness.ssl.create_default_context
_orig_resolve_safe = harness._resolve_safe
harness.socket.socket = lambda *a, **k: _fs
harness.ssl.create_default_context = lambda: _BadCtx()
harness._resolve_safe = lambda h, p: (
    socket.AF_INET, harness.ipaddress.ip_address("93.184.216.34"), p)
try:
    try:
        harness._fetch_once("https://example.com/")
    except Exception:
        pass
    check("fetch closes raw socket on TLS failure", _fs.closed)
finally:
    harness.socket.socket = _orig_sock_factory
    harness.ssl.create_default_context = _orig_ctx_factory
    harness._resolve_safe = _orig_resolve_safe

class _RecordSock(_FakeSock):
    def __init__(self):
        super().__init__()
        self.connects = []
    def connect(self, addr):
        self.connects.append(addr)
        raise OSError("stop after connect")

_rs = _RecordSock()
harness.socket.socket = lambda *a, **k: _rs
harness._resolve_safe = lambda h, p: (
    socket.AF_INET, harness.ipaddress.ip_address("93.184.216.34"), p)
try:
    try:
        harness._fetch_once("http://example.com/")
    except OSError:
        pass
    check("fetch pins validated IP in connect",
          bool(_rs.connects) and _rs.connects[0][0] == "93.184.216.34")
finally:
    harness.socket.socket = _orig_sock_factory
    harness._resolve_safe = _orig_resolve_safe

# P1-3: LLM exception persists assistant placeholder; no consecutive user
_orig_llm_chat = harness.agent.llm_chat
_err_calls = []
def _fake_fail_then_ok(messages, tools=None):
    _err_calls.append([dict(m) for m in messages])
    if len(_err_calls) == 1:
        raise RuntimeError("boom")
    return {"role": "assistant", "content": "ok"}
harness.agent.llm_chat = _fake_fail_then_ok
try:
    _con = harness.db()
    _sid = _con.execute("INSERT INTO sessions(ts,title) VALUES(0,'err')").lastrowid
    _con.commit()
    try:
        harness.chat(_con, _sid, "第一问")
    except RuntimeError:
        pass
    harness.chat(_con, _sid, "第二问")
    _con.close()
finally:
    harness.agent.llm_chat = _orig_llm_chat
_roles = [m["role"] for m in _err_calls[-1]]
check("chat exception leaves no consecutive user",
      not any(a == "user" and b == "user" for a, b in zip(_roles, _roles[1:])))
check("chat exception history has assistant error", "assistant" in _roles)

# P1-4: compact_history clips single oversized turn
_single = [{"role": "user", "content": "x" * 30000}]
_k_kept, _k_sum = harness.compact_history(_single, max_chars=24000)
check("compact_history clips single oversized turn",
      len(_k_kept[0]["content"]) < 30000 and
      harness._history_chars(_k_kept) <= 24000 and bool(_k_sum))

# P1-5: redact BEFORE clipping, expanded secret patterns, eval.jsonl redacted
_orig_key = main.KEY
main.KEY = "SECRET_TEST_KEY_1234567890"
try:
    _sample = "A" * 990 + "SECRET_TEST_KEY_1234567890" + " tail"
    _clipped = harness._clip(_sample)
    check("clip redacts before truncating", "SECRET_TEST_KEY" not in _clipped
          and "SECRET_TES" not in _clipped)
    _red = harness._redact_text(
        "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP Bearer abcdefghijklmnop "
        "ANTHROPIC_API_KEY=sk-ant-1234567890")
    check("redaction covers AWS/Bearer/Anthropic",
          all(x not in _red for x in
              ("AKIAABCDEFGHIJKLMNOP", "abcdefghijklmnop", "sk-ant-1234567890")))
finally:
    main.KEY = _orig_key

_orig_base, _orig_eval = main.BASE, main.EVAL
_orig_llm_chat = main.llm_chat
_eval_td = pathlib.Path(tempfile.mkdtemp(prefix="eval-redact-"))
main.BASE = _eval_td; main.EVAL = _eval_td / "eval.jsonl"
main.KEY = "SECRET_EVAL_KEY_123456"
main.llm_chat = lambda messages, tools=None: {"role": "assistant", "content": "done"}
try:
    main.run("请处理 SECRET_EVAL_KEY_123456")
    _eval_line = main.EVAL.read_text(encoding="utf-8")
    check("eval.jsonl redacts secrets",
          "SECRET_EVAL_KEY_123456" not in _eval_line)
finally:
    main.BASE = _orig_base; main.EVAL = _orig_eval
    main.llm_chat = _orig_llm_chat
    main.KEY = _orig_key

# P1-6 / P2-8: loopback Host whitelist (DNS rebinding), 404 session, headers
_orig_tok = os.environ.pop("AGENT_TOKEN", None)
srv, port = _run_server(harness.Handler)
try:
    _c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    _body = json.dumps({"keywords": ["evil"], "hard_reject": []}).encode()
    _c.request("POST", "/api/rules", body=_body, headers={
        "Content-Type": "application/json",
        "Host": f"evil.example:{port}",
        "Origin": f"http://evil.example:{port}"})
    _rr = _c.getresponse(); _rr.read(); _hdr = {k.lower(): v for k, v in _rr.getheaders()}
    _st = _rr.status; _c.close()
    check("DNS rebinding Host/Origin rejected 403", _st == 403)
    check("security headers present",
          _hdr.get("x-content-type-options") == "nosniff" and
          _hdr.get("x-frame-options") == "DENY" and
          "content-security-policy" in _hdr)
    st, _ = _http_req(port, "GET", "/api/sessions/999999")
    check("harness missing session returns 404", st == 404)
    # verify rule was not changed by rebinding attempt
    _chk = harness.db()
    _kw = json.loads(_chk.execute(
        "SELECT value FROM settings WHERE key='keywords'").fetchone()[0])
    _chk.close()
    check("DNS rebinding did not modify rules", _kw != ["evil"])
finally:
    srv.shutdown(); srv.server_close()
    if _orig_tok is not None:
        os.environ["AGENT_TOKEN"] = _orig_tok

# P2-4: POST /api/key type validation + atomic 0600 .env write + cleanup
_old_hbase = harness.BASE
_td_key = pathlib.Path(tempfile.mkdtemp(prefix="key-env-"))
harness.BASE = _td_key
os.environ["AGENT_TOKEN"] = "secret-token"
_orig_key2 = main.KEY
srv, port = _run_server(harness.Handler)
try:
    st, _ = _http_req(port, "POST", "/api/key", {"key": None},
                      {"X-Agent-Token": "secret-token"})
    check("POST /api/key rejects null type 400", st == 400)
    st, _ = _http_req(port, "POST", "/api/key", {"key": "unit-test-key"},
                      {"X-Agent-Token": "secret-token"})
    _envfile = _td_key / ".env"
    _mode = (_envfile.stat().st_mode & 0o777) if _envfile.exists() else None
    check("POST /api/key writes .env atomically 0600",
          st == 200 and _mode == 0o600 and
          "LLM_API_KEY=unit-test-key" in _envfile.read_text(encoding="utf-8") and
          not list(_td_key.glob(".env.*.tmp")))
finally:
    main.KEY = _orig_key2
    harness.BASE = _old_hbase
    srv.shutdown(); srv.server_close()
    if old_tok is not None:
        os.environ["AGENT_TOKEN"] = old_tok
    else:
        os.environ.pop("AGENT_TOKEN", None)

# P2-3: harness delegation uses harness DB; app.db enables WAL + memory FTS
_old_hdb = harness.DB
_old_adb = webapp.DB
_td_h = pathlib.Path(tempfile.mkdtemp(prefix="hdb-"))
_td_a = pathlib.Path(tempfile.mkdtemp(prefix="adb-"))
harness.DB = _td_h / "harness.db"
webapp.DB = _td_a / "app.db"
os.environ["AGENT_TOKEN"] = "secret-token"
srv, port = _run_server(harness.Handler)
try:
    st, _ = _http_req(port, "POST", "/api/rules",
                      {"keywords": ["harness-only-kw"], "hard_reject": ["x"]},
                      {"X-Agent-Token": "secret-token"})
    _hc = harness.db()
    _hkw = json.loads(_hc.execute(
        "SELECT value FROM settings WHERE key='keywords'").fetchone()[0])
    _hc.close()
    _akw = None
    if webapp.DB.exists():
        _ac = sqlite3.connect(webapp.DB); _ac.row_factory = sqlite3.Row
        try:
            _row = _ac.execute(
                "SELECT value FROM settings WHERE key='keywords'").fetchone()
            _akw = json.loads(_row["value"]) if _row else None
        finally:
            _ac.close()
    check("harness delegated rules update harness.DB", st == 200 and
          _hkw == ["harness-only-kw"] and _akw != ["harness-only-kw"])
    _ac2 = webapp.db()
    _jm = _ac2.execute("PRAGMA journal_mode").fetchone()[0].lower()
    _fts = _ac2.execute(
        "SELECT 1 FROM sqlite_master WHERE name='memory_fts'").fetchone()
    _ac2.close()
    check("app.db enables WAL and memory_fts", _jm == "wal" and bool(_fts))
finally:
    harness.DB = _old_hdb
    webapp.DB = _old_adb
    srv.shutdown(); srv.server_close()
    if old_tok is not None:
        os.environ["AGENT_TOKEN"] = old_tok
    else:
        os.environ.pop("AGENT_TOKEN", None)

# P2-8 app: jobs delete missing returns 404; useLlm without key adds note
os.environ["AGENT_TOKEN"] = "secret-token"
srv, port = _run_server(webapp.Handler)
try:
    st, _ = _http_req(port, "POST", "/api/jobs/delete", {"id": 999999},
                      {"X-Agent-Token": "secret-token"})
    check("app jobs delete missing returns 404", st == 404)
    _orig_key3 = main.KEY; main.KEY = ""
    try:
        st, raw = _http_req(port, "POST", "/api/evaluate",
                            {"text": "AI评测实习生", "useLlm": True},
                            {"X-Agent-Token": "secret-token"})
        _j = json.loads(raw)
        check("app useLlm without key notes keyword fallback",
              st == 200 and "未配置模型密钥" in _j.get("note", ""))
    finally:
        main.KEY = _orig_key3
finally:
    srv.shutdown(); srv.server_close()
    if old_tok is not None:
        os.environ["AGENT_TOKEN"] = old_tok
    else:
        os.environ.pop("AGENT_TOKEN", None)

# P2-1: stopword-filtered Chinese memory tokens + relevance ranking + no write
_orig_mbase = main.BASE
main.BASE = pathlib.Path(tempfile.mkdtemp(prefix="mem-rank-"))
try:
    for _i in range(5):
        main.remember(f"我的第{_i}条无关笔记")
    main.remember("目标城市是深圳南山")
    _res = main.recall(5, "我的目标城市是深圳南山吗？")
    check("memory ranking beats stopword noise",
          bool(_res) and "目标城市是深圳南山" in _res[0])
    _mc = main._mem_con()
    _before = _mc.total_changes
    main.recall(5, "南山", con=_mc)
    check("recall does not trigger write transaction",
          (not _mc.in_transaction) and _mc.total_changes == _before)
    _mc.close()
finally:
    main.BASE = _orig_mbase

# P2-2: negation/contrast edge cases (main.py matches demo.html)
for _text, _expect in [
    ("AI评测 不做测试只做剪辑", "REJECT"),
    ("AI评测 虽然不要求加班可要剪辑", "REJECT"),
    ("AI评测 无需经验且不涉及视频剪辑", "PASS"),
    ("AI评测 不会剪辑", "PASS"),
    ("AI评测 不可剪辑", "PASS"),
    ("AI评测 不涉及:剪辑", "PASS"),
    ("AI评测 不涉及AI和剪辑", "PASS"),
    ("AI评测 无需经验且要剪辑", "REJECT"),
]:
    check(f"screen rule6: {_text} -> {_expect}",
          main.evaluate_job(_text)["verdict"] == _expect)

# P2-7: semantic JSON parsing (trailing braces), REJECT correction, system role
_orig_llm_chat = main.llm_chat
try:
    main.llm_chat = lambda messages, tools=None: {
        "role": "assistant",
        "content": '{"verdict":"PASS","reason":"ok"}（注：忽略 {foo}）'}
    _sem_ok = main.evaluate_job_semantic("AI评测实习生")
    check("semantic JSON ignores trailing braces",
          _sem_ok["verdict_source"] == "semantic" and
          _sem_ok["semantic"].get("reason") == "ok")
    _sem_msgs = []
    main.llm_chat = lambda messages, tools=None: (
        _sem_msgs.append(messages) or
        {"role": "assistant", "content": '{"verdict":"REJECT","reason":"硬拒"}'})
    _sem_rej = main.evaluate_job_semantic("AI评测实习生")
    check("semantic accepts REJECT correction",
          _sem_rej["verdict"] == "REJECT" and
          _sem_rej["verdict_source"] == "semantic")
    check("semantic prompt uses system role",
          bool(_sem_msgs) and _sem_msgs[-1][0]["role"] == "system")
finally:
    main.llm_chat = _orig_llm_chat

# P2-10: non-loopback startup refuses without AGENT_TOKEN
_repo = pathlib.Path(harness.__file__).parent
_env_clean = {k: v for k, v in os.environ.items() if k != "AGENT_TOKEN"}
for _script in ("harness.py", "app.py"):
    _cp = subprocess.run(
        [sys.executable, str(_repo / _script), "--host", "0.0.0.0"],
        env=_env_clean, cwd=str(_repo), capture_output=True, text=True, timeout=10)
    check(f"{_script} refuses non-loopback without token",
          _cp.returncode != 0 and "AGENT_TOKEN" in (_cp.stderr + _cp.stdout))

for k, v in _saved_injected_env.items():
    if v is None:
        os.environ.pop(k, None)
    else:
        os.environ[k] = v
print("round 6 audit6 regression tests passed")
