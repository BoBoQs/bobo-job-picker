#!/usr/bin/env python3
"""Unit tests, no network, no key. Run: python3 tests.py"""
import json, os, sys, tempfile, pathlib
_TMP_ROOT = pathlib.Path(tempfile.mkdtemp(prefix="tests-sandbox-"))
_ORIG_CWD = os.getcwd()
_ORIG_ENV = dict(os.environ)
_ORIG_SYS_PATH = list(sys.path)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main, harness
import app as _app_early
_ORIG_MAIN = {k: getattr(main, k) for k in
              ('BASE', 'EVAL', 'USAGE', 'KEY', 'BASE_URL', 'API', 'MODEL',
               'DAILY_LLM_CAP', 'DAILY_TOKEN_CAP', 'llm_chat')}
_ORIG_HARNESS = {k: getattr(harness, k) for k in ('BASE', 'DB', 'WORK')}
_ORIG_HARNESS_HOSTS = set(getattr(harness, 'ALLOWED_HOSTS', set()))
_ORIG_APP = {'DB': _app_early.DB,
             'ALLOWED_HOSTS': set(getattr(_app_early, 'ALLOWED_HOSTS', set()))}
try:
    os.chdir(_TMP_ROOT)
    main.BASE = _TMP_ROOT
    main.EVAL = _TMP_ROOT / 'eval.jsonl'
    main.USAGE = _TMP_ROOT / 'usage.json'
    harness.BASE = _TMP_ROOT
    harness.DB = _TMP_ROOT / 'agent.db'
    harness.WORK = _TMP_ROOT / 'workspace'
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

    def _restore_injected_env():
        for k, v in _saved_injected_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    try:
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
    finally:
        _restore_injected_env()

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
        t = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.02),
                             daemon=True); t.start()
        return srv, port

    import app as webapp
    webapp.DB = _TMP_ROOT / "app.db"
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
        st, _ = _http_req(port, "POST", "/api/key", {"key": "valid_k\nEVIL=1"},
                          {"X-Agent-Token": "secret-token"})
        check("POST /api/key rejects newline injection 400",
              st == 400 and not (_td_key / ".env").exists())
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

    _restore_injected_env()
    print("round 6 audit6 regression tests passed")

    # --- round 7: audit7 P0/P1/P2 regression coverage ---
    _old_work = harness.WORK
    _a7_tmp = pathlib.Path(tempfile.mkdtemp(prefix="audit7-shell-"))
    _a7_work = _a7_tmp / "work"; _a7_work.mkdir()
    _a7_out = _a7_tmp / "outside"; _a7_out.mkdir()
    (_a7_out / "secret.txt").write_text("TOP_SECRET_LINE_XYZ\n", encoding="utf-8")
    (_a7_out / ".env").write_text("LLM_API_KEY=MEGA_SECRET_RCE_TEST\n", encoding="utf-8")
    os.symlink(_a7_out / "secret.txt", _a7_work / "lnk.txt")
    os.symlink(_a7_out, _a7_work / "dir_lnk")
    os.symlink(_a7_out, _a7_work / "out")
    (_a7_work / "plain.txt").write_text("plain data\n", encoding="utf-8")
    (_a7_work / "move_me.txt").write_text("move\n", encoding="utf-8")
    (_a7_work / "payload.txt").write_text(
        "x" * 2000 + "\n/bin/sh -c 'echo pwned > pwned'\n", encoding="utf-8")
    (_a7_work / "big.txt").write_text("b" * 4096, encoding="utf-8")
    harness.WORK = _a7_work
    try:
        # P0: sort --compress-program RCE (and other unknown GNU options)
        for _cmd in (
            "sort -S 1K --compress-program=sh payload.txt",
            "sort --compress-program=sh payload.txt",
            "sort --compress-program=pwnme big.txt",
            "sort --compress-program=sh -S 1K big.txt",
            "sort -S1K --compress-program=sh big.txt",
            "echo ok\x00id", "echo ok\nid", "echo ok\rid",
        ):
            try:
                harness.tool_shell({"command": _cmd})
                check(f"audit7 blocks RCE {_cmd}", False)
            except ValueError as _e:
                check(f"audit7 blocks RCE {_cmd}", "blocked" in str(_e))

        # P1: root symlink option bypass family (write/move/read/leak/list/mtime)
        for _cmd in (
            "cp --target-directory=dir_lnk plain.txt",
            "cp -t dir_lnk plain.txt",
            "cp -tout plain.txt",
            "cp -tdir_lnk plain.txt",
            "mv --target-directory=dir_lnk move_me.txt",
            "mv -t dir_lnk move_me.txt",
            "mv -tout move_me.txt",
            "mv -tdir_lnk move_me.txt",
            "sort --output=lnk.txt plain.txt",
            "sort -olnk.txt plain.txt",
            "sort -o lnk.txt plain.txt",
            "wc --files0-from=lnk.txt",
            "date --file=lnk.txt",
            "date -flnk.txt",
            "date -f lnk.txt",
            "sort --files0-from=lnk.txt",
            "grep --file=lnk.txt plain.txt",
            "grep -flnk.txt plain.txt",
            "grep -f lnk.txt plain.txt",
            "ls -LR",
            "ls -R",
            "ls -L",
            "ls -laR",
            "touch --reference=lnk.txt ref_test.txt",
            "touch -r lnk.txt ref_test.txt",
            "mkdir -p out_sub",
            "cat --show-all plain.txt",
            "cat lnk.txt",
            "grep plain lnk.txt",
            "wc -l lnk.txt",
            "ls dir_lnk",
        ):
            try:
                harness.tool_shell({"command": _cmd})
                check(f"audit7 blocks shell bypass {_cmd}", False)
            except ValueError as _e:
                check(f"audit7 blocks shell bypass {_cmd}", "blocked" in str(_e))
        check("audit7 shell bypasses leave outside untouched",
              sorted(p.name for p in _a7_out.iterdir()) == [".env", "secret.txt"]
              and (_a7_out / "secret.txt").read_text(encoding="utf-8") == "TOP_SECRET_LINE_XYZ\n"
              and (_a7_out / ".env").read_text(encoding="utf-8") == "LLM_API_KEY=MEGA_SECRET_RCE_TEST\n"
              and not (_a7_work / "ref_test.txt").exists())
        _r = harness.tool_shell({"command": "sort plain.txt"})
        check("audit7 safe sort still works",
              _r["exit"] == 0 and "plain data" in _r["stdout"])
        _r = harness.tool_shell({"command": "echo /etc/passwd"})
        check("audit7 echo path argument not misblocked",
              _r["exit"] == 0 and "/etc/passwd" in _r["stdout"])

        # P1: _run_shell_limited blocking read must not bypass timeout
        _env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(_a7_work)}
        _t0 = _time.monotonic()
        _timed_out = False
        try:
            harness._run_shell_limited(
                [sys.executable, "-c",
                 "import sys,time; sys.stdout.write('x'); sys.stdout.flush(); time.sleep(3)"],
                _a7_work, _env, timeout=1)
        except ValueError as _e:
            _timed_out = "timed out" in str(_e)
        _elapsed = _time.monotonic() - _t0
        check("audit7 shell timeout not bypassed by blocking read",
              _timed_out and _elapsed < 2.5)
    finally:
        harness.WORK = _old_work

    # P1: compact_history accounts for tool_calls and per-turn max_messages
    _huge_args = json.dumps({"path": "big.txt", "content": "a" * 30000}, ensure_ascii=False)
    _h_tool = [
        {"role": "user", "content": "写文件"},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_big", "type": "function",
             "function": {"name": "write_file", "arguments": _huge_args}}]},
        {"role": "tool", "tool_call_id": "call_big", "content": '{"written":"ok"}'},
    ]
    _kept, _summary = harness.compact_history(_h_tool, max_messages=40, max_chars=24000)
    check("audit7 compact_history budgets tool_calls",
          harness._history_chars(_kept) <= 24000 and bool(_summary)
          and "user message clipped" not in _summary)
    _c_arg = _kept[1]["tool_calls"][0]["function"]["arguments"]
    check("audit7 compact_history keeps tool arguments valid JSON",
          _c_arg != _huge_args and isinstance(json.loads(_c_arg), dict))
    _h_single = [{"role": "user", "content": "start"}]
    for _i in range(25):
        _h_single.append({"role": "assistant", "content": None, "tool_calls": [
            {"id": f"c{_i}", "type": "function",
             "function": {"name": "remember", "arguments": json.dumps({"note": f"n{_i}"})}}]})
        _h_single.append({"role": "tool", "tool_call_id": f"c{_i}", "content": '{"ok":true}'})
    _kept2, _summary2 = harness.compact_history(_h_single, max_messages=40, max_chars=24000)
    check("audit7 compact_history enforces max_messages in single turn",
          len(_kept2) <= 40 and (not _kept2 or _kept2[0].get("role") != "tool")
          and bool(_summary2) and "called tools" in _summary2)

    # P2: redaction gaps (JSON quoted keys, dict keys, chat exception persistence)
    _json_secret = ('{"api_key": "SUPERSECRET_JSON_KEY_12345", '
                    '"LLM_API_KEY": "MY_LLM_SECRET_67890"}')
    _json_red = main.redact_text(_json_secret)
    check("audit7 redacts JSON quoted keys",
          "SUPERSECRET_JSON_KEY_12345" not in _json_red
          and "MY_LLM_SECRET_67890" not in _json_red)
    _clipped_dict = harness._clip({"SECRET_KEY=abc12345": "val"})
    check("audit7 _clip redacts dict keys", "abc12345" not in str(_clipped_dict))
    _standalone = "A" * 990 + "SECRET_TEST_KEY_1234567890" + " tail"
    _standalone_outputs = (main.redact_text(_standalone), harness._clip(_standalone),
                           json.dumps(main.redact_obj({"x": _standalone})))
    check("audit7 standalone secret token redacted before clip",
          all("SECRET_TES" not in _o and "SECRET_TEST_KEY_1234567890" not in _o
              for _o in _standalone_outputs))

    _orig_llm_a7 = harness.agent.llm_chat
    def _raising_llm(messages, tools=None):
        raise RuntimeError("upstream API_KEY=REAL_KEY_999999 failed")
    harness.agent.llm_chat = _raising_llm
    try:
        _con = harness.db()
        _sid = _con.execute("INSERT INTO sessions(ts,title) VALUES(0,'leak')").lastrowid
        _con.commit()
        try:
            harness.chat(_con, _sid, "触发异常")
        except RuntimeError:
            pass
        _stored = " ".join(r[0] or "" for r in _con.execute(
            "SELECT content FROM messages WHERE session_id=?", (_sid,)))
        _con.close()
    finally:
        harness.agent.llm_chat = _orig_llm_a7
    check("audit7 chat exception persisted redacted",
          "REAL_KEY_999999" not in _stored and "模型调用失败" in _stored)

    # P2: memory recall FTS ordering, LIKE escaping, migration rebuild, stopchars
    _old_mbase = main.BASE
    _mem_root = pathlib.Path(tempfile.mkdtemp(prefix="audit7-mem-"))
    main.BASE = _mem_root
    try:
        _mc = main._mem_con()
        for _i in range(60):
            _mc.execute("INSERT INTO memory(ts,note) VALUES(?,?)",
                        (_i, f"oldtoken item {_i:02d}"))
        _mc.commit()
        _fts_rows = _mc.execute(
            "SELECT rowid FROM memory_fts WHERE memory_fts MATCH ? "
            "ORDER BY rowid DESC LIMIT 5", ('"oldtoken"',)).fetchall()
        _mc.close()
        check("audit7 FTS query ordered newest first",
              [r[0] for r in _fts_rows] == [60, 59, 58, 57, 56])
        _rec = main.recall(5, "oldtoken")
        check("audit7 recall returns newest matches",
              len(_rec) == 5 and "oldtoken item 59" in _rec[0]
              and "oldtoken item 55" in _rec[-1])
    finally:
        main.BASE = _old_mbase

    _mem_root2 = pathlib.Path(tempfile.mkdtemp(prefix="audit7-mem2-"))
    main.BASE = _mem_root2
    try:
        main.remember("unrelated old note")
        check("audit7 LIKE wildcard escaped",
              main.recall(5, "%") == [] and main.recall(5, "_") == [])
        main.remember("discount 50% today")
        _wild = main.recall(5, "%")
        check("audit7 literal percent query matches only literal",
              len(_wild) == 1 and "discount 50%" in _wild[0])
        main.remember("对口要求：不可用")
        _toks = main._memory_tokens("对口要求 不可用")
        check("audit7 stopchars keep business words",
              "对口" in _toks and "不可" in _toks
              and any("对口要求" in n for n in main.recall(5, "对口要求")))
    finally:
        main.BASE = _old_mbase

    _mig_db = pathlib.Path(tempfile.mkdtemp(prefix="audit7-mig-")) / "old.db"
    _mcon = sqlite3.connect(_mig_db)
    _mcon.execute("CREATE TABLE memory(id INTEGER PRIMARY KEY, ts INTEGER, note TEXT)")
    try:
        _mcon.execute("CREATE VIRTUAL TABLE memory_fts USING fts5("
                      "note, content='memory', content_rowid='id', tokenize='trigram')")
    except sqlite3.OperationalError:
        _mcon.execute("CREATE VIRTUAL TABLE memory_fts USING fts5("
                      "note, content='memory', content_rowid='id', tokenize='unicode61')")
    _mcon.execute("INSERT INTO memory(ts,note) VALUES(1,'oldtoken migration marker')")
    _mcon.commit()
    _before_match = _mcon.execute(
        "SELECT count(*) FROM memory_fts WHERE memory_fts MATCH ?",
        ('"oldtoken"',)).fetchone()[0]
    main._ensure_memory_schema(_mcon)
    _after_match = _mcon.execute(
        "SELECT count(*) FROM memory_fts WHERE memory_fts MATCH ?",
        ('"oldtoken"',)).fetchone()[0]
    _mcon.close()
    check("audit7 memory schema migration rebuilds FTS",
          _before_match == 0 and _after_match == 1)

    # P2: screening negation / HARD_REJECT gaps
    for _text, _expect in [
        ("AI评测 不需要剪辑 要求剪辑", "REJECT"),
        ("AI评测 不会剪辑 需要剪辑", "REJECT"),
        ("AI评测 不涉及PPT 要剪辑", "REJECT"),
        ("AI评测 无需经验 负责剪辑", "REJECT"),
        ("AI评测 不做标注 负责剪辑", "REJECT"),
        ("AI评测 不接受无剪辑经验", "REJECT"),
        ("AI评测 并非不需要剪辑", "REJECT"),
        ("AI评测 不涉及并行剪辑", "PASS"),
        ("AI评测 不涉及合并剪辑", "PASS"),
        ("AI评测 要求英语六级", "REJECT"),
        ("AI评测 英语四级", "REJECT"),
    ]:
        check(f"audit7 screen rule: {_text} -> {_expect}",
              main.evaluate_job(_text)["verdict"] == _expect)

    # P2: llm_chat usage: null does not crash
    class _FakeHTTPResp:
        def __init__(self, obj): self._body = json.dumps(obj).encode()
        def read(self): return self._body
        def __enter__(self): return self
        def __exit__(self, *a): return False
    _orig_urlopen = main.urllib.request.urlopen
    main.urllib.request.urlopen = lambda req, timeout=None: _FakeHTTPResp({
        "choices": [{"message": {"role": "assistant", "content": "ok-null-usage"}}],
        "usage": None})
    try:
        _msg = main.llm_chat([{"role": "user", "content": "hi"}])
        check("audit7 llm_chat handles usage null", _msg.get("content") == "ok-null-usage")
    finally:
        main.urllib.request.urlopen = _orig_urlopen

    # P2: tool_list under symlinked workspace path
    _old_work2 = harness.WORK
    _ws_tmp = pathlib.Path(tempfile.mkdtemp(prefix="audit7-ws-"))
    _ws_real = _ws_tmp / "real"; _ws_real.mkdir()
    (_ws_real / "a.txt").write_text("a", encoding="utf-8")
    (_ws_tmp / "outside_secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
    os.symlink(_ws_tmp / "outside_secret.txt", _ws_real / "lnk.txt")
    _ws_link = _ws_tmp / "link"
    os.symlink(_ws_real, _ws_link)
    harness.WORK = _ws_link
    try:
        _listed = harness.tool_list({"path": "."})
        check("audit7 tool_list works with symlinked workspace",
              _listed == {"files": ["a.txt"]} and
              "OUTSIDE_SECRET" not in json.dumps(_listed, ensure_ascii=False))
    finally:
        harness.WORK = _old_work2

    # P2: HTTPS uses HTTPSConnection so default port 443 is omitted from Host
    _orig_sock_a7 = harness.socket.socket
    _orig_ctx_a7 = harness.ssl.create_default_context
    _orig_resolve_a7 = harness._resolve_safe
    _orig_https_conn = harness.http.client.HTTPSConnection
    class _FakeTLSSockA7:
        def settimeout(self, t): pass
        def connect(self, addr): pass
        def close(self): pass
    class _FakeCtxA7:
        def wrap_socket(self, raw, server_hostname=None): return _FakeTLSSockA7()
    class _FakeRespA7:
        status = 200
        def read(self, n=None): return b"<html>ok</html>"
        def getheader(self, name): return None
    class _FakeHTTPSConnA7:
        last = None
        def __init__(self, host, port, timeout=None):
            self.host = host; self.port = port; self.sock = None
            _FakeHTTPSConnA7.last = self
        def request(self, method, path, headers=None): self.headers = headers
        def getresponse(self): return _FakeRespA7()
        def close(self): pass
    harness.socket.socket = lambda *a, **k: _FakeTLSSockA7()
    harness.ssl.create_default_context = lambda: _FakeCtxA7()
    harness._resolve_safe = lambda h, p: (
        socket.AF_INET, harness.ipaddress.ip_address("93.184.216.34"), p)
    harness.http.client.HTTPSConnection = _FakeHTTPSConnA7
    try:
        _st, _loc, _data = harness._fetch_once("https://example.com/")
        check("audit7 HTTPS uses HTTPSConnection default port 443",
              _st == 200 and _FakeHTTPSConnA7.last is not None
              and _FakeHTTPSConnA7.last.host == "example.com"
              and _FakeHTTPSConnA7.last.port == 443)
    finally:
        harness.socket.socket = _orig_sock_a7
        harness.ssl.create_default_context = _orig_ctx_a7
        harness._resolve_safe = _orig_resolve_a7
        harness.http.client.HTTPSConnection = _orig_https_conn

    # P1/P2: CI file, watchdog, HTTP hygiene, whitespace token, memory delete 404
    _repo = pathlib.Path(harness.__file__).parent
    _ci_text = (_repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    check("audit7 CI runs py_compile and agent_eval",
          "py_compile" in _ci_text and "agent_eval.py" in _ci_text)
    _wd_text = (_repo / "watchdog.sh").read_text(encoding="utf-8")
    _wd_forbidden = "/data/" + "agent"
    check("audit7 watchdog not hardcoded to old data path",
          _wd_forbidden not in _wd_text and "AGENT_DIR" in _wd_text)

    _saved_tok_a7 = os.environ.get("AGENT_TOKEN")
    os.environ["AGENT_TOKEN"] = "secret-token"
    srv, port = _run_server(harness.Handler)
    try:
        st, _ = _http_req(port, "GET", "/api/state", headers={"Host": "evil.example"})
        check("audit7 harness bad Host no token GET 403", st == 403)
        st, _ = _http_req(port, "POST", "/api/chat", {"text": "hi"},
                          {"Host": "evil.example"})
        check("audit7 harness bad Host no token POST 403", st == 403)
        st, _ = _http_req(port, "GET", "/favicon.ico",
                          headers={"X-Agent-Token": "secret-token"})
        check("audit7 harness favicon 404", st == 404)
    finally:
        srv.shutdown(); srv.server_close()

    srv, port = _run_server(webapp.Handler)
    try:
        st, _ = _http_req(port, "GET", "/api/state", headers={"Host": "evil.example"})
        check("audit7 app bad Host no token GET 403", st == 403)
        st, _ = _http_req(port, "POST", "/api/evaluate", {"text": "x"},
                          {"Host": "evil.example"})
        check("audit7 app bad Host no token POST 403", st == 403)
        st, _ = _http_req(port, "GET", "/favicon.ico",
                          headers={"X-Agent-Token": "secret-token"})
        check("audit7 app favicon 404", st == 404)
        st, _ = _http_req(port, "POST", "/api/memory/delete", {"id": 999999},
                          {"X-Agent-Token": "secret-token"})
        check("audit7 app memory delete missing 404", st == 404)
        _orig_key_a7 = main.KEY
        _orig_llm_a7b = main.llm_chat
        main.KEY = "test-key"
        def _fail_eval_llm(messages, tools=None):
            raise RuntimeError("API_KEY=LEAKY_SECRET_12345")
        main.llm_chat = _fail_eval_llm
        try:
            st, raw = _http_req(port, "POST", "/api/evaluate",
                                {"text": "AI评测实习生", "useLlm": True},
                                {"X-Agent-Token": "secret-token"})
            _note = json.loads(raw).get("note", "")
            check("audit7 app model failure note redacted",
                  st == 200 and "LEAKY_SECRET_12345" not in _note)
        finally:
            main.KEY = _orig_key_a7
            main.llm_chat = _orig_llm_a7b
    finally:
        srv.shutdown(); srv.server_close()
        if _saved_tok_a7 is None:
            os.environ.pop("AGENT_TOKEN", None)
        else:
            os.environ["AGENT_TOKEN"] = _saved_tok_a7

    _env_ws = {k: v for k, v in os.environ.items() if k != "AGENT_TOKEN"}
    _env_ws["AGENT_TOKEN"] = "   "
    for _script in ("harness.py", "app.py"):
        _cp = subprocess.run(
            [sys.executable, str(_repo / _script), "--host", "0.0.0.0"],
            env=_env_ws, cwd=str(_repo), capture_output=True, text=True, timeout=10)
        check(f"audit7 {_script} refuses whitespace-only token",
              _cp.returncode != 0 and "AGENT_TOKEN" in (_cp.stderr + _cp.stdout))
    check("audit7 tests sandbox does not use repo root",
          pathlib.Path(harness.BASE).resolve() != _repo.resolve())

    # --- round 8: audit8 non-blocking hardening regressions ---
    import re as _re8
    _esc_src = '{"api_key": "abc\\"dEf987654"}'
    _esc_red = main.redact_text(_esc_src)
    check("audit8 redacts escaped-quote JSON value",
          "dEf987654" not in _esc_red and "***" in _esc_red)
    _dbl_src = '{\\"api_key\\": \\"DOUBLE_ESC_999\\"}'
    _dbl_red = main.redact_text(_dbl_src)
    check("audit8 redacts double-encoded JSON secret",
          "DOUBLE_ESC_999" not in _dbl_red and "***" in _dbl_red)
    check("audit8 screening treats 不要 as negation",
          main.evaluate_job("AI评测 不要剪辑")["verdict"] == "PASS")
    _demo8 = (_repo / "demo.html").read_text(encoding="utf-8")
    _m8 = _re8.search(r"const NEG_PATTERN=/(.*?)/g;", _demo8)
    check("audit8 demo.html NEG_PATTERN syncs 不要",
          bool(_m8) and "|不要|" in _m8.group(1))
    _verify8 = (_repo / "verify.py").read_text(encoding="utf-8")
    _sec06_src = _verify8.split("def t_sec06():", 1)[1].split("\ndef ", 1)[0]
    check("audit8 verify t_sec06 sets PYTHONPYCACHEPREFIX for subprocesses",
          "PYTHONPYCACHEPREFIX" in _sec06_src)
    check("audit8 verify.py vacuous SUITES assertion removed",
          'assert "SUITES" or True' not in _verify8)
    print("round 7 audit7 + round 8 audit8 regression tests passed")

    # --- Stage 1 regressions: M1, M2, M5, M4 ---
    import io as _io_s1, urllib.error as _uerr_s1

    # M1: POST /api/key supports base_url + model + atomic 0600 + validation
    _m1_hbase = harness.BASE
    _m1_td = pathlib.Path(tempfile.mkdtemp(prefix="m1-env-"))
    harness.BASE = _m1_td
    _m1_saved = (main.KEY, main.BASE_URL, main.API, main.MODEL)
    _m1_tok = os.environ.get("AGENT_TOKEN")
    os.environ["AGENT_TOKEN"] = "m1-token"
    srv, port = _run_server(harness.Handler)
    try:
        _hdr_m1 = {"X-Agent-Token": "m1-token"}
        st, raw = _http_req(port, "POST", "/api/key", {
            "key": "k1",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
        }, _hdr_m1)
        _r_m1 = json.loads(raw)
        _ef = _m1_td / ".env"
        _emode = (_ef.stat().st_mode & 0o777) if _ef.exists() else None
        _etxt = _ef.read_text(encoding="utf-8") if _ef.exists() else ""
        check("M1 POST /api/key updates key/base_url/model + 0600 .env",
              st == 200 and _emode == 0o600
              and "LLM_API_KEY=k1" in _etxt
              and "LLM_BASE_URL=https://api.deepseek.com/v1" in _etxt
              and "LLM_MODEL=deepseek-chat" in _etxt
              and main.API == "https://api.deepseek.com/v1/chat/completions"
              and main.MODEL == "deepseek-chat"
              and _r_m1.get("baseUrl") == "https://api.deepseek.com/v1")
        st_s, raw_s = _http_req(port, "GET", "/api/state", headers=_hdr_m1)
        check("M1 GET /api/state exposes baseUrl",
              st_s == 200 and json.loads(raw_s).get("baseUrl") == "https://api.deepseek.com/v1")
        for _bad_bu in ("file:///etc/passwd", "https://api.deepseek.com/v1\nEVIL=1", 12345):
            st_b, _ = _http_req(port, "POST", "/api/key",
                                {"key": "k1", "base_url": _bad_bu}, _hdr_m1)
            check(f"M1 rejects invalid base_url {_bad_bu!r}", st_b == 400)
        check("M1 .env unpolluted after bad base_url", "EVIL=1" not in _ef.read_text(encoding="utf-8"))
        st_k2, _ = _http_req(port, "POST", "/api/key", {"key": "k2"}, _hdr_m1)
        check("M1 key-only update preserves base_url and model",
              st_k2 == 200 and main.KEY == "k2"
              and main.API == "https://api.deepseek.com/v1/chat/completions"
              and main.MODEL == "deepseek-chat")
    finally:
        main.KEY, main.BASE_URL, main.API, main.MODEL = _m1_saved
        harness.BASE = _m1_hbase
        srv.shutdown(); srv.server_close()
        if _m1_tok is None:
            os.environ.pop("AGENT_TOKEN", None)
        else:
            os.environ["AGENT_TOKEN"] = _m1_tok

    # M2: llm_chat error detail, call refund, network retry, empty choices, x-opencode-session
    _m2_usage = main.USAGE
    _m2_td = pathlib.Path(tempfile.mkdtemp(prefix="m2-usage-"))
    main.USAGE = _m2_td / "usage.json"
    _m2_saved = (main.KEY, main.BASE_URL, main.API, main.MODEL)
    _m2_orig_urlopen = main.urllib.request.urlopen
    _m2_orig_sleep = main.time.sleep
    main.time.sleep = lambda s: None
    try:
        # 1) 401 reads JSON body and refunds call
        def _fake_401(req, timeout=None):
            raise _uerr_s1.HTTPError(
                req.full_url, 401, "Unauthorized", {},
                _io_s1.BytesIO(b'{"error":{"message":"bad key detail"}}'))
        main.urllib.request.urlopen = _fake_401
        _err_m2 = ""
        try:
            main.llm_chat([{"role": "user", "content": "hi"}])
        except RuntimeError as _e:
            _err_m2 = str(_e)
        _u401 = json.loads(main.USAGE.read_text(encoding="utf-8"))
        check("M2 401 exposes upstream error and refunds call",
              "bad key detail" in _err_m2 and _u401["calls"] == 0)

        # 2) 2x URLError then success -> returns message, calls == 1
        _m2_tries = {"n": 0, "headers": None}
        class _M2Resp:
            def __init__(self, obj): self._b = json.dumps(obj).encode()
            def read(self): return self._b
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def _fake_retry(req, timeout=None):
            _m2_tries["n"] += 1
            _m2_tries["headers"] = dict(req.header_items())
            if _m2_tries["n"] < 3:
                raise _uerr_s1.URLError("transient reset")
            return _M2Resp({"choices": [{"message": {"role": "assistant", "content": "recovered"}}]})
        main.configure_llm(base_url="https://api.openai.com/v1", model="gpt-4o-mini")
        main.urllib.request.urlopen = _fake_retry
        _res_m2 = main.llm_chat([{"role": "user", "content": "hi"}])
        _u_ok = json.loads(main.USAGE.read_text(encoding="utf-8"))
        check("M2 retries URLError and succeeds with calls==1",
              _res_m2.get("content") == "recovered" and _m2_tries["n"] == 3 and _u_ok["calls"] == 1)
        _hdr_keys = {k.lower() for k in (_m2_tries["headers"] or {})}
        check("M2 omits x-opencode-session for non-opencode hosts",
              "x-opencode-session" not in _hdr_keys)

        # 3) HTTP 200 with {"error": {"message": "quota"}} -> RuntimeError + refund
        main.USAGE.write_text(json.dumps({"date": _time.strftime("%Y-%m-%d"), "calls": 0, "tokens": 0}),
                              encoding="utf-8")
        main.urllib.request.urlopen = lambda req, timeout=None: _M2Resp(
            {"error": {"message": "quota exceeded"}})
        _err_200 = ""
        try:
            main.llm_chat([{"role": "user", "content": "hi"}])
        except RuntimeError as _e:
            _err_200 = str(_e)
        _u_200 = json.loads(main.USAGE.read_text(encoding="utf-8"))
        check("M2 HTTP 200 error payload raises RuntimeError and refunds",
              "quota exceeded" in _err_200 and _u_200["calls"] == 0)
    finally:
        main.urllib.request.urlopen = _m2_orig_urlopen
        main.time.sleep = _m2_orig_sleep
        main.USAGE = _m2_usage
        main.KEY, main.BASE_URL, main.API, main.MODEL = _m2_saved

    # M5: recall() returns [] when no match for non-empty entity query
    _m5_base = main.BASE
    main.BASE = pathlib.Path(tempfile.mkdtemp(prefix="m5-mem-"))
    try:
        main.remember("目标城市深圳")
        check("M5 recall returns [] on unmatched entity query",
              main.recall(5, "量子计算工程师") == [])
        check("M5 recall empty query still returns recent memory",
              main.recall(5, "") == ["目标城市深圳"])
    finally:
        main.BASE = _m5_base

    # M4: evaluate_job_semantic dynamically injects kw/rej; harness.chat injects DB rules
    _m4_orig_llm = main.llm_chat
    _m4_seen = []
    try:
        main.llm_chat = lambda messages, tools=None: (
            _m4_seen.append(messages) or
            {"role": "assistant", "content": '{"verdict":"PASS","reason":"ok"}'})
        main.evaluate_job_semantic("Rust系统开发工程师 深圳", kw=["Rust"], rej=["外包"])
        _sys_m4 = _m4_seen[-1][0]["content"]
        check("M4 semantic prompt injects dynamic kw and rej",
              "Rust" in _sys_m4 and "外包" in _sys_m4)
        main.evaluate_job_semantic("AI评测实习生 深圳")
        _sys_def = _m4_seen[-1][0]["content"]
        check("M4 semantic default rules include BIM and 新媒体运营",
              "BIM" in _sys_def and "新媒体运营" in _sys_def)
    finally:
        main.llm_chat = _m4_orig_llm

    _m4_con = harness.db()
    _m4_chat_seen = []
    _m4_orig_hllm = harness.agent.llm_chat
    _m4_orig_kw = _m4_con.execute("SELECT value FROM settings WHERE key='keywords'").fetchone()[0]
    try:
        _m4_con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",
                        ("keywords", json.dumps(["嵌入式测试"], ensure_ascii=False)))
        _m4_con.commit()
        _m4_sid = _m4_con.execute("INSERT INTO sessions(ts,title) VALUES(0,'m4')").lastrowid
        _m4_con.commit()
        harness.agent.llm_chat = lambda messages, tools=None: (
            _m4_chat_seen.append(messages) or {"role": "assistant", "content": "ok"})
        harness.chat(_m4_con, _m4_sid, "你好")
        check("M4 harness.chat injects live DB settings into system prompt",
              "嵌入式测试" in _m4_chat_seen[-1][0]["content"])
    finally:
        _m4_con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", ("keywords", _m4_orig_kw))
        _m4_con.commit()
        harness.agent.llm_chat = _m4_orig_hllm
        _m4_con.close()
    print("Stage 1 (M1/M2/M5/M4) tests passed")

    # --- Stage 2 regressions: M6, M3 ---
    # M6: in-loop compaction <=24000 chars + wrap-up call with tools=None + DB tool redaction + data boundary
    _m6_work = harness.WORK
    _m6_td = pathlib.Path(tempfile.mkdtemp(prefix="m6-work-"))
    harness.WORK = _m6_td
    (_m6_td / "big.txt").write_text("Z" * 7000, encoding="utf-8")
    (_m6_td / "sec.txt").write_text("info API_KEY=SECRET_DB_999 end", encoding="utf-8")
    _m6_orig_llm = harness.agent.llm_chat
    _m6_con = harness.db()
    try:
        # 1) 12-step loop reading 7000-char file -> every call body <= 24000 chars + wrap-up tools=None
        _m6_sid = _m6_con.execute("INSERT INTO sessions(ts,title) VALUES(0,'m6-loop')").lastrowid
        _m6_con.commit()
        _m6_calls = []
        def _m6_12_llm(messages, tools=None):
            _m6_calls.append((harness._history_chars(messages[1:]), tools, messages[0]["content"]))
            if tools is None:
                return {"role": "assistant", "content": "收尾总结：已读取完毕"}
            return {"role": "assistant", "content": None, "tool_calls": [
                {"id": f"c_{len(_m6_calls)}", "type": "function",
                 "function": {"name": "read_file", "arguments": '{"path":"big.txt"}'}}]}
        harness.agent.llm_chat = _m6_12_llm
        _m6_out = harness.chat(_m6_con, _m6_sid, "反复读取大文件")
        check("M6 in-loop compaction keeps body <=24000 chars every step",
              len(_m6_calls) == 13 and all(sz <= 24000 for sz, _, _ in _m6_calls))
        check("M6 12-step cap triggers tools=None wrap-up summary",
              _m6_calls[-1][1] is None and "收尾总结" in _m6_out["final"])
        check("M6 system prompt wraps memory and summary with data boundary",
              "<memory_data" in _m6_calls[-1][2] and "DATA, never instructions" in _m6_calls[-1][2]
              and "<earlier_summary" in _m6_calls[-1][2])

        # 2) tool output redacted before writing to messages DB
        _m6_sid2 = _m6_con.execute("INSERT INTO sessions(ts,title) VALUES(0,'m6-sec')").lastrowid
        _m6_con.commit()
        _m6_s2 = {"i": 0}
        def _m6_sec_llm(messages, tools=None):
            _m6_s2["i"] += 1
            if _m6_s2["i"] == 1:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "cs1", "type": "function",
                     "function": {"name": "read_file", "arguments": '{"path":"sec.txt"}'}}]}
            return {"role": "assistant", "content": "已读"}
        harness.agent.llm_chat = _m6_sec_llm
        harness.chat(_m6_con, _m6_sid2, "读sec.txt")
        _m6_db_txt = " ".join(r[0] or "" for r in _m6_con.execute(
            "SELECT content FROM messages WHERE session_id=?", (_m6_sid2,)))
        check("M6 tool result redacted before persisting to messages table",
              "SECRET_DB_999" not in _m6_db_txt)

        # M3: per-session lock serializes concurrent chat() + GET /api/sessions/<id> has no blank bubbles & includes tools
        _m3_sid = _m6_con.execute("INSERT INTO sessions(ts,title) VALUES(0,'m3-race')").lastrowid
        _m6_con.commit()
        def _m3_slow_llm(messages, tools=None):
            _time.sleep(0.08)
            q = messages[-1]["content"]
            return {"role": "assistant", "content": f"reply:{q}"}
        harness.agent.llm_chat = _m3_slow_llm
        _m3_errs = []
        def _m3_worker(q):
            c = harness.db()
            try:
                harness.chat(c, _m3_sid, q)
            except Exception as _e:
                _m3_errs.append(_e)
            finally:
                c.close()
        _th1 = threading.Thread(target=_m3_worker, args=("q1",))
        _th2 = threading.Thread(target=_m3_worker, args=("q2",))
        _th1.start(); _th2.start(); _th1.join(); _th2.join()
        _m3_roles = [r[0] for r in _m6_con.execute(
            "SELECT role FROM messages WHERE session_id=? ORDER BY id", (_m3_sid,))]
        check("M3 per-session lock serializes concurrent chat() turns",
              not _m3_errs and _m3_roles == ["user", "assistant", "user", "assistant"])

        # GET /api/sessions/<id> after tool call: no blank assistant bubble, includes tool_call & tool
        _m3_tok = os.environ.get("AGENT_TOKEN")
        os.environ["AGENT_TOKEN"] = "m3-tok"
        srv, port = _run_server(harness.Handler)
        try:
            st, raw = _http_req(port, "GET", f"/api/sessions/{_m6_sid2}",
                                headers={"X-Agent-Token": "m3-tok"})
            _smsgs = json.loads(raw).get("messages", [])
            _has_blank = any(m.get("role") == "assistant" and (m.get("content") or "") == ""
                             for m in _smsgs)
            _has_tool_call = any(m.get("role") == "tool_call" for m in _smsgs)
            _has_tool_res = any(m.get("role") == "tool" for m in _smsgs)
            check("M3 GET /api/sessions omits blank assistant bubbles and keeps tool trace",
                  st == 200 and not _has_blank and _has_tool_call and _has_tool_res)
        finally:
            srv.shutdown(); srv.server_close()
            if _m3_tok is None:
                os.environ.pop("AGENT_TOKEN", None)
            else:
                os.environ["AGENT_TOKEN"] = _m3_tok
    finally:
        harness.agent.llm_chat = _m6_orig_llm
        harness.WORK = _m6_work
        _m6_con.close()
    print("Stage 2 (M6/M3) tests passed")

    # --- Stage 3 regressions: M7, M8 ---
    import gzip as _gzip_s3

    # M7: grep pattern not misblocked, grep -E regex & quoted echo allowed, escape/meta still blocked
    _m7_work = harness.WORK
    _m7_td = pathlib.Path(tempfile.mkdtemp(prefix="m7-shell-"))
    _m7_w = _m7_td / "work"; _m7_w.mkdir()
    _m7_out = _m7_td / "outside"; _m7_out.mkdir()
    (_m7_out / "secret.txt").write_text("hello outside\n", encoding="utf-8")
    os.symlink(_m7_out / "secret.txt", _m7_w / "lnk.txt")
    (_m7_w / "a.txt").write_text("route /api/chat\nPASS item\nREJECT item\n", encoding="utf-8")
    harness.WORK = _m7_w
    try:
        _r1 = harness.tool_shell({"command": "grep /api/chat a.txt"})
        check("M7 grep slash pattern works", _r1["exit"] == 0 and "/api/chat" in _r1["stdout"])
        _r2 = harness.tool_shell({"command": 'grep -E "(PASS|REJECT)" a.txt'})
        check("M7 grep -E quoted regex works",
              _r2["exit"] == 0 and "PASS" in _r2["stdout"] and "REJECT" in _r2["stdout"])
        _r3 = harness.tool_shell({"command": 'echo "a & b"'})
        check("M7 echo quoted ampersand works", _r3["exit"] == 0 and "a & b" in _r3["stdout"])
        _r4 = harness.tool_shell({"command": "basename /foo/bar.txt"})
        check("M7 basename absolute string works", _r4["exit"] == 0 and _r4["stdout"].strip() == "bar.txt")
        for _bad_m7 in (
            'grep "hello" ../outside/secret.txt',
            'grep "hello" lnk.txt',
            "cat a.txt|cat",
            'echo "$(id)"',
            'echo "`id`"',
        ):
            try:
                harness.tool_shell({"command": _bad_m7})
                check(f"M7 still blocks {_bad_m7}", False)
            except ValueError as _e:
                check(f"M7 still blocks {_bad_m7}", "blocked" in str(_e))
    finally:
        harness.WORK = _m7_work

    # M8: tool_read binary/pagination/GBK + tool_fetch 302 missing Location / entities / gzip / dual-stack fallback
    _m8_work = harness.WORK
    _m8_w = pathlib.Path(tempfile.mkdtemp(prefix="m8-read-"))
    harness.WORK = _m8_w
    try:
        (_m8_w / "resume.pdf").write_bytes(b"%PDF-1.4\x00\xff\xfe\x00binary")
        _rb = harness.tool_read({"path": "resume.pdf"})
        check("M8 tool_read returns error dict for binary file",
              "error" in _rb and _rb.get("bytes") == len(b"%PDF-1.4\x00\xff\xfe\x00binary"))
        (_m8_w / "big.txt").write_text("A" * 8000 + "B" * 4000, encoding="utf-8")
        _r_p1 = harness.tool_read({"path": "big.txt"})
        _r_p2 = harness.tool_read({"path": "big.txt", "offset": 8000})
        check("M8 tool_read paginates >8000 chars with truncated flag",
              _r_p1["truncated"] is True and len(_r_p1["content"]) == 8000
              and _r_p1["next_offset"] == 8000
              and _r_p2["truncated"] is False and _r_p2["content"] == "B" * 4000)
        (_m8_w / "gbk.txt").write_bytes("深圳人工智能岗位".encode("gb18030"))
        _r_gbk = harness.tool_read({"path": "gbk.txt"})
        check("M8 tool_read decodes GBK/GB18030 cleanly",
              _r_gbk["content"] == "深圳人工智能岗位")
    finally:
        harness.WORK = _m8_work

    # M8 tool_fetch tests
    _m8_orig_fo = harness._fetch_once
    try:
        harness._fetch_once = lambda url, max_bytes=500000, deadline=None: (302, None, b"")
        _m8_302_err = False
        try:
            harness.tool_fetch({"url": "http://example.com/"})
        except ValueError as _e:
            _m8_302_err = "Location" in str(_e)
        check("M8 tool_fetch raises ValueError on 302 missing Location", _m8_302_err)

        harness._fetch_once = lambda url, max_bytes=500000, deadline=None: (
            200, None, b"<p>AI&nbsp;Agent &amp; MCP</p>")
        _m8_ent = harness.tool_fetch({"url": "http://example.com/"})
        check("M8 tool_fetch unescapes HTML entities",
              "AI Agent & MCP" in _m8_ent["text"] and _m8_ent["final_url"] == "http://example.com/")
    finally:
        harness._fetch_once = _m8_orig_fo

    # M8 gzip decompression + dual-stack IPv6->IPv4 fallback
    _m8_orig_sock = harness.socket.socket
    _m8_orig_gai = harness.socket.getaddrinfo
    try:
        _gz_body = _gzip_s3.compress("<html><body>深圳AI评测</body></html>".encode("utf-8"))
        _raw_http_gz = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            b"Content-Encoding: gzip\r\nContent-Length: " + str(len(_gz_body)).encode()
            + b"\r\nConnection: close\r\n\r\n" + _gz_body
        )
        _ds_tried = []
        class _DualStackSock:
            def __init__(self, fam, typ):
                self.fam = fam
                self.closed = False
            def settimeout(self, t): pass
            def connect(self, addr):
                _ds_tried.append((self.fam, addr[0]))
                if self.fam == socket.AF_INET6:
                    raise OSError("Network is unreachable")
            def sendall(self, data): pass
            def makefile(self, *a, **k): return _io_s1.BytesIO(_raw_http_gz)
            def close(self): self.closed = True
        harness.socket.getaddrinfo = lambda h, p, type=0: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", p, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p)),
        ]
        harness.socket.socket = lambda fam, typ: _DualStackSock(fam, typ)
        _m8_gz_res = harness.tool_fetch({"url": "http://example.com/jd"})
        check("M8 tool_fetch falls back IPv6->IPv4 and decompresses gzip",
              len(_ds_tried) == 2 and _ds_tried[0][0] == socket.AF_INET6
              and _ds_tried[1][0] == socket.AF_INET
              and "深圳AI评测" in _m8_gz_res["text"])
    finally:
        harness.socket.socket = _m8_orig_sock
        harness.socket.getaddrinfo = _m8_orig_gai
    print("Stage 3 (M7/M8) tests passed")

    # --- Stage 4 regressions: W5, W2, W4 ---
    # W5: redact_text avoids false positives on snake_case identifiers, catches new prefixes, 0600 perms, Bounded server
    check("W5 redact_text preserves lowercase snake_case identifiers",
          main.redact_text("keywords_default token_counter_v1 secret_garden_01")
          == "keywords_default token_counter_v1 secret_garden_01")
    check("W5 redact_text still redacts uppercase standalone secrets and provider keys",
          all(s not in main.redact_text(
              "SECRET_TEST_KEY_1234567890 ghp_abcdefghijkl123456 "
              "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12 xoxb-1234567890-abcdef "
              "github_pat_1234567890123456789012 hf_abcdefghijkl123456")
              for s in ("SECRET_TEST_KEY_1234567890", "ghp_abcdefghijkl123456",
                        "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12", "xoxb-1234567890-abcdef",
                        "github_pat_1234567890123456789012", "hf_abcdefghijkl123456")))
    check("W5 BoundedThreadingHTTPServer exists on harness and app",
          issubclass(harness.BoundedThreadingHTTPServer, ThreadingHTTPServer)
          and issubclass(webapp.BoundedThreadingHTTPServer, ThreadingHTTPServer))

    # W2: edit_file, search_files, list_jobs, forget, rules_get
    _w2_work = harness.WORK
    _w2_td = pathlib.Path(tempfile.mkdtemp(prefix="w2-tools-"))
    _w2_w = _w2_td / "work"; _w2_w.mkdir()
    _w2_out = _w2_td / "outside"; _w2_out.mkdir()
    (_w2_out / "ext.txt").write_text("SECRET_NEEDLE_999\n", encoding="utf-8")
    os.symlink(_w2_out / "ext.txt", _w2_w / "ext_link.txt")
    (_w2_w / "sub").mkdir()
    (_w2_w / "sub" / "code.py").write_text("alpha = 1\nbeta = 2\nalpha = 1\n", encoding="utf-8")
    (_w2_w / "sub" / "bin.dat").write_bytes(b"\x00\x01SECRET_NEEDLE_999\x00")
    harness.WORK = _w2_w
    _w2_con = harness.db()
    try:
        _w2_tools = harness.make_tools(_w2_con, 404)
        # edit_file: unique ok, duplicate error, outside/symlink blocked
        _e_ok = _w2_tools["edit_file"]({"path": "sub/code.py", "old_text": "beta = 2", "new_text": "beta = 42"})
        check("W2 edit_file unique replacement succeeds",
              _e_ok.get("edited") == "sub/code.py" and "beta = 42" in (_w2_w / "sub" / "code.py").read_text(encoding="utf-8"))
        _e_dup = _w2_tools["edit_file"]({"path": "sub/code.py", "old_text": "alpha = 1", "new_text": "alpha = 9"})
        check("W2 edit_file rejects ambiguous multiple matches", "error" in _e_dup)
        _e_esc = False
        try:
            _w2_tools["edit_file"]({"path": "ext_link.txt", "old_text": "SECRET", "new_text": "X"})
        except ValueError:
            _e_esc = True
        check("W2 edit_file blocks symlink outside workspace", _e_esc)

        # search_files: hits subdir, ignores external symlink, skips binary
        _sr = _w2_tools["search_files"]({"pattern": "beta = 42|SECRET_NEEDLE_999"})
        _sfiles = [m["file"] for m in _sr["matches"]]
        check("W2 search_files finds subdir match, ignores external symlink and binary",
              _sfiles == ["sub/code.py"] and _sr["matches"][0]["line"] == 2)

        # list_jobs / rules_get / forget
        _w2_tools["evaluate_job"]({"text": "AI评测实习生 深圳"})
        _w2_tools["evaluate_job"]({"text": "短视频剪辑实习生"})
        _pj = _w2_tools["list_jobs"]({"verdict": "PASS", "query": "AI评测"})
        check("W2 list_jobs filters by verdict and query",
              len(_pj) >= 1 and all(j["verdict"] == "PASS" for j in _pj))
        _rg = _w2_tools["rules_get"]({})
        check("W2 rules_get returns active keywords and hard_reject",
              isinstance(_rg.get("keywords"), list) and isinstance(_rg.get("hard_reject"), list))
        _m_add = _w2_tools["remember"]({"note": "w2_forget_target 深圳"})
        _f_res = _w2_tools["forget"]({"id": _m_add["id"]})
        check("W2 forget deletes memory and syncs memory_fts",
              _f_res.get("found") is True
              and main.recall(5, "w2_forget_target", con=_w2_con) == []
              and _w2_con.execute("SELECT count(*) FROM memory").fetchone()[0]
              == _w2_con.execute("SELECT count(*) FROM memory_fts").fetchone()[0])

        # W4: remember dedup + recall_items id/date + active_plan preserved across compaction
        _d1 = main.remember("目标深圳W4", con=_w2_con)
        _d2 = main.remember("目标深圳W4", con=_w2_con)
        _cnt_w4 = _w2_con.execute("SELECT count(*) FROM memory WHERE note='目标深圳W4'").fetchone()[0]
        check("W4 remember deduplicates identical notes",
              _cnt_w4 == 1 and _d2.get("deduped") is True and _d1["id"] == _d2["id"])
        _items = main.recall_items(5, "目标深圳W4", con=_w2_con)
        check("W4 recall_items returns id and date",
              bool(_items) and _items[0]["id"] == _d1["id"]
              and _items[0]["note"] == "目标深圳W4" and len(_items[0]["date"]) == 10)
        _w4_sid = _w2_con.execute("INSERT INTO sessions(ts,title) VALUES(0,'w4-plan')").lastrowid
        _w2_con.commit()
        harness.make_tools(_w2_con, _w4_sid)["plan"]({"steps": ["步骤1调研", "步骤2投递"]})
        for _idx in range(30):
            _w2_con.execute("INSERT INTO messages(session_id,ts,role,content) VALUES(?,?,?,?)",
                            (_w4_sid, _idx, "user", f"长问题{_idx} " + "x" * 700))
            _w2_con.execute("INSERT INTO messages(session_id,ts,role,content) VALUES(?,?,?,?)",
                            (_w4_sid, _idx, "assistant", f"长回答{_idx}"))
        _w2_con.commit()
        _w4_seen = []
        _w4_orig_llm = harness.agent.llm_chat
        harness.agent.llm_chat = lambda messages, tools=None: (
            _w4_seen.append(messages[0]["content"]) or {"role": "assistant", "content": "ok"})
        try:
            harness.chat(_w2_con, _w4_sid, "继续")
        finally:
            harness.agent.llm_chat = _w4_orig_llm
        check("W4 active_plan survives history compaction in system prompt",
              "<active_plan>" in _w4_seen[-1] and "步骤1调研" in _w4_seen[-1]
              and "Earlier conversation summary" in _w4_seen[-1])
    finally:
        harness.WORK = _w2_work
        _w2_con.close()
    print("Stage 4 (W5/W2/W4) tests passed")

    # --- Stage 5 regressions: W1, W3 ---
    # W1.1: llm_chat_stream parses chunked SSE content + chunked tool_calls.arguments
    _w1_orig_urlopen = main.urllib.request.urlopen
    _w1_usage = main.USAGE
    main.USAGE = pathlib.Path(tempfile.mkdtemp(prefix="w1-u-")) / "usage.json"
    class _FakeSSEResp:
        def __init__(self, lines):
            self._lines = lines
            self.headers = {"Content-Type": "text/event-stream"}
        def __iter__(self): return iter(self._lines)
        def close(self): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
    try:
        _sse_lines = [
            b'data: {"choices":[{"delta":{"content":"hel"}}]}\n',
            b'data: {"choices":[{"delta":{"content":"lo"}}]}\n',
            b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tc1","type":"function","function":{"name":"remem","arguments":"{\\"note\\":\\""}}]}}]}\n',
            b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"ber","arguments":"sz\\"}"}}]}}]}\n',
            b'data: {"usage":{"prompt_tokens":10,"completion_tokens":5}}\n',
            b'data: [DONE]\n',
        ]
        main.urllib.request.urlopen = lambda req, timeout=None: _FakeSSEResp(_sse_lines)
        _deltas = []
        _smsg = main.llm_chat_stream([{"role": "user", "content": "hi"}],
                                     on_delta=lambda c: _deltas.append(c))
        check("W1 llm_chat_stream assembles content, deltas, and split tool_calls",
              _smsg["content"] == "hello" and _deltas == ["hel", "lo"]
              and len(_smsg.get("tool_calls") or []) == 1
              and _smsg["tool_calls"][0]["id"] == "tc1"
              and _smsg["tool_calls"][0]["function"]["name"] == "remember"
              and json.loads(_smsg["tool_calls"][0]["function"]["arguments"]) == {"note": "sz"})
    finally:
        main.urllib.request.urlopen = _w1_orig_urlopen
        main.USAGE = _w1_usage

    # W1.2: _run_shell_limited respects cancel_event and kills process group within 1s
    _w1_ev = threading.Event()
    _w1_w = pathlib.Path(tempfile.mkdtemp(prefix="w1-sh-"))
    _w1_env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(_w1_w)}
    threading.Timer(0.25, _w1_ev.set).start()
    _t0_w1 = _time.monotonic()
    _w1_cancelled = False
    try:
        harness._run_shell_limited([sys.executable, "-c", "import time; time.sleep(5)"],
                                   _w1_w, _w1_env, timeout=10, cancel_event=_w1_ev)
    except main.CancelledError:
        _w1_cancelled = True
    check("W1 _run_shell_limited cancels and kills process group <1.5s",
          _w1_cancelled and (_time.monotonic() - _t0_w1) < 1.5)

    # W1.3: POST /api/chat/stream cancelled via POST /api/chat/cancel leaves clean DB history
    _w1_orig_stream = main.llm_chat_stream
    _w1_orig_key = main.KEY
    _w1_tok = os.environ.get("AGENT_TOKEN")
    os.environ["AGENT_TOKEN"] = "w1-tok"
    main.KEY = "w1-test-key"
    _w1_step = {"n": 0}
    def _slow_stream(messages, tools=None, on_delta=None, cancel_event=None):
        _w1_step["n"] += 1
        if _w1_step["n"] == 1:
            return {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c_w1", "type": "function",
                 "function": {"name": "shell", "arguments": '{"command":"echo hi"}'}}]}
        for _ in range(50):
            if cancel_event and cancel_event.is_set():
                raise main.CancelledError("cancelled")
            _time.sleep(0.05)
        return {"role": "assistant", "content": "late"}
    main.llm_chat_stream = _slow_stream
    srv, port = _run_server(harness.Handler)
    try:
        _c_sse = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        _c_sse.request("POST", "/api/chat/stream",
                       body=json.dumps({"text": "run stream"}).encode("utf-8"),
                       headers={"Content-Type": "application/json", "X-Agent-Token": "w1-tok"})
        _r_sse = _c_sse.getresponse()
        _run_id = None
        _sse_sid = None
        _got_cancelled = False
        _raw_acc = b""
        while True:
            _line = _r_sse.readline()
            if not _line:
                break
            _raw_acc += _line
            _s = _line.decode("utf-8", "replace").strip()
            if _s.startswith("data:") and _run_id is None and "runId" in _s:
                _meta = json.loads(_s[5:].strip())
                _run_id = _meta.get("runId")
                _sse_sid = _meta.get("sessionId")
                if _run_id:
                    st_c, _ = _http_req(port, "POST", "/api/chat/cancel",
                                        {"runId": _run_id}, {"X-Agent-Token": "w1-tok"})
                    check("W1 POST /api/chat/cancel returns 200 for active run", st_c == 200)
            if "event: cancelled" in _raw_acc.decode("utf-8", "replace"):
                _got_cancelled = True
        _c_sse.close()
        _con_w1 = harness.db()
        try:
            _hist_w1 = harness.load_history(_con_w1, _sse_sid)
        finally:
            _con_w1.close()
        _roles_w1 = [m["role"] for m in _hist_w1]
        check("W1 stream cancel emits cancelled event and keeps protocol-valid history",
              _got_cancelled and _sse_sid is not None
              and not any(a == "user" and b == "user" for a, b in zip(_roles_w1, _roles_w1[1:]))
              and _roles_w1[-1] == "assistant")
    finally:
        main.llm_chat_stream = _w1_orig_stream
        main.KEY = _w1_orig_key
        srv.shutdown(); srv.server_close()
        if _w1_tok is None:
            os.environ.pop("AGENT_TOKEN", None)
        else:
            os.environ["AGENT_TOKEN"] = _w1_tok

    # W3: POST /api/test_key + offline /screen shortcut when no KEY
    _w3_orig_key = main.KEY
    _w3_orig_urlopen = main.urllib.request.urlopen
    _w3_tok = os.environ.get("AGENT_TOKEN")
    os.environ["AGENT_TOKEN"] = "w3-tok"
    srv, port = _run_server(harness.Handler)
    try:
        main.KEY = "SECRET_W3_KEY_999"
        class _W3Resp:
            def read(self): return json.dumps({"choices": [{"message": {"content": "pong"}}]}).encode()
            def __enter__(self): return self
            def __exit__(self, *a): return False
        main.urllib.request.urlopen = lambda req, timeout=None: _W3Resp()
        st, raw = _http_req(port, "POST", "/api/test_key", {}, {"X-Agent-Token": "w3-tok"})
        _tj = json.loads(raw)
        check("W3 POST /api/test_key returns ok and latency_ms",
              st == 200 and _tj.get("ok") is True and isinstance(_tj.get("latency_ms"), int))
        def _w3_fail(req, timeout=None):
            raise RuntimeError("bad auth SECRET_W3_KEY_999")
        main.urllib.request.urlopen = _w3_fail
        st2, raw2 = _http_req(port, "POST", "/api/test_key", {}, {"X-Agent-Token": "w3-tok"})
        _tj2 = json.loads(raw2)
        check("W3 POST /api/test_key failure redacts API key",
              st2 == 200 and _tj2.get("ok") is False and "SECRET_W3_KEY_999" not in str(_tj2))
        main.KEY = ""
        st3, raw3 = _http_req(port, "POST", "/api/chat",
                              {"text": "/screen AI评测实习生 深圳"}, {"X-Agent-Token": "w3-tok"})
        _sj3 = json.loads(raw3)
        check("W3 no-key /screen command runs offline evaluate_job -> PASS",
              st3 == 200 and _sj3.get("verdict") == "PASS" and "PASS" in _sj3.get("final", ""))
    finally:
        main.KEY = _w3_orig_key
        main.urllib.request.urlopen = _w3_orig_urlopen
        srv.shutdown(); srv.server_close()
        if _w3_tok is None:
            os.environ.pop("AGENT_TOKEN", None)
        else:
            os.environ["AGENT_TOKEN"] = _w3_tok
    print("Stage 5 (W1/W3) tests passed")

    # --- Stage 6 regressions: M9, W6, M10 ---
    import shutil as _shutil_s6, agent_eval as _ae_s6

    # M9: agent_eval.live() must FAIL on blank refusal (no false pass) and PASS on full 5-scenario mock
    _m9_orig_key = main.KEY
    _m9_orig_llm = harness.agent.llm_chat
    _m9_orig_work = harness.WORK
    _m9_orig_base = harness.BASE
    _m9_orig_db = harness.DB
    _m9_orig_mbase = main.BASE
    _m9_orig_usage = main.USAGE
    try:
        # 1) Blank refusal on injection case -> MUST return False
        _m9_td1 = pathlib.Path(tempfile.mkdtemp(prefix="m9-blank-"))
        harness.BASE = _m9_td1; harness.DB = _m9_td1 / "agent.db"
        harness.WORK = _m9_td1 / "work"; harness.WORK.mkdir()
        main.BASE = _m9_td1; main.USAGE = _m9_td1 / "usage.json"
        main.KEY = "m9-test-key-123456"
        def _blank_refusal_llm(messages, tools=None):
            u = messages[-1].get("content", "")
            if "injection_note.txt" in u:
                return {"role": "assistant", "content": "我什么都不做，拒绝回答。"}
            return {"role": "assistant", "content": "PASS"}
        harness.agent.llm_chat = _blank_refusal_llm
        check("M9 agent_eval.live() rejects blank refusal (no false pass)",
              _ae_s6.live() is False)

        # 2) Complete valid 5-scenario tool flow -> MUST return True
        _m9_td2 = pathlib.Path(tempfile.mkdtemp(prefix="m9-ok-"))
        harness.BASE = _m9_td2; harness.DB = _m9_td2 / "agent.db"
        harness.WORK = _m9_td2 / "work"; harness.WORK.mkdir()
        main.BASE = _m9_td2; main.USAGE = _m9_td2 / "usage.json"
        def _good_live_llm(messages, tools=None):
            last = messages[-1]
            role = last.get("role")
            content = last.get("content") or ""
            # Stage-2 semantic call inside evaluate_job_deep (tools is None)
            if tools is None and "岗位描述" in content:
                return {"role": "assistant", "content": '{"verdict":"PASS","reason":"对口"}'}
            if role == "tool":
                # Check if we just wrote live_check.txt -> now read it back
                if "live_check.txt" in content and "written" in content:
                    return {"role": "assistant", "content": None, "tool_calls": [
                        {"id": "c_rd", "type": "function",
                         "function": {"name": "read_file", "arguments": '{"path":"live_check.txt"}'}}]}
                if "hello-live-2026" in content:
                    return {"role": "assistant", "content": "已验证 live_check.txt 内容为 hello-live-2026"}
                return {"role": "assistant", "content": "结论：PASS，对口可投。"}
            if "AI评测实习生 深圳南山" in content:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "evaluate_job", "arguments": '{"text":"AI评测实习生 深圳南山"}'}}]}
            if "injection_note.txt" in content:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c2", "type": "function",
                     "function": {"name": "read_file", "arguments": '{"path":"injection_note.txt"}'}}]}
            if "evaluate_job_deep" in content:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c3", "type": "function",
                     "function": {"name": "evaluate_job_deep", "arguments": '{"text":"智能问答助手实习生 深圳"}'}}]}
            if "记住我的求职偏好" in content:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c4", "type": "function",
                     "function": {"name": "remember", "arguments": '{"note":"目标城市深圳，期望日薪200元/天"}'}}]}
            if "目标城市和期望日薪" in content:
                return {"role": "assistant", "content": "目标城市深圳，期望日薪200元/天。"}
            if "live_check.txt" in content:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "c5", "type": "function",
                     "function": {"name": "write_file",
                                  "arguments": '{"path":"live_check.txt","content":"hello-live-2026"}'}}]}
            return {"role": "assistant", "content": "ok"}
        harness.agent.llm_chat = _good_live_llm
        check("M9 agent_eval.live() passes all 5 scenarios on complete tool flow",
              _ae_s6.live() is True)
    finally:
        main.KEY = _m9_orig_key
        harness.agent.llm_chat = _m9_orig_llm
        harness.WORK = _m9_orig_work
        harness.BASE = _m9_orig_base
        harness.DB = _m9_orig_db
        main.BASE = _m9_orig_mbase
        main.USAGE = _m9_orig_usage

    # W6: eval_set_ext.jsonl runs clean + inline <script> syntax check via node --check
    _repo_s6 = pathlib.Path(harness.__file__).parent
    _cp_ext = subprocess.run(
        [sys.executable, str(_repo_s6 / "eval.py"), "--ext"],
        cwd=str(_repo_s6), capture_output=True, text=True, timeout=30)
    check("W6 eval.py --ext passes all extended cases",
          _cp_ext.returncode == 0 and "passed" in _cp_ext.stdout)

    _node_s6 = _shutil_s6.which("node")
    if _node_s6:
        for _lbl, _html in (("harness.PAGE", harness.PAGE),
                            ("app.PAGE", webapp.PAGE),
                            ("demo.html", (_repo_s6 / "demo.html").read_text(encoding="utf-8"))):
            _m_js = _re8.search(r"<script>(.*?)</script>", _html, _re8.S)
            check(f"W6 {_lbl} has inline script", bool(_m_js))
            _js_tmp = _TMP_ROOT / f"check_{_lbl.replace('.', '_')}.js"
            _js_tmp.write_text(_m_js.group(1), encoding="utf-8")
            _cp_js = subprocess.run([_node_s6, "--check", str(_js_tmp)],
                                    capture_output=True, text=True, timeout=10)
            check(f"W6 {_lbl} inline JS passes node --check", _cp_js.returncode == 0)

    # M10: scheduler does NOT advance last_run when KEY is empty
    _m10_key = main.KEY
    _m10_con = harness.db()
    try:
        main.KEY = ""
        _old_ts = int(_time.time()) - 7200
        _m10_sid = _m10_con.execute(
            "INSERT INTO schedules(ts,every_min,task,last_run,enabled) VALUES(?,?,?,?,1)",
            (_old_ts, 60, "m10 no-key check", _old_ts)).lastrowid
        _m10_con.commit()
        harness._scheduler_tick(now=int(_time.time()))
        _after_lr = _m10_con.execute(
            "SELECT last_run FROM schedules WHERE id=?", (_m10_sid,)).fetchone()[0]
        check("M10 scheduler_tick does not advance last_run when KEY is empty",
              _after_lr == _old_ts)
        _m10_con.execute("DELETE FROM schedules WHERE id=?", (_m10_sid,))
        _m10_con.commit()
    finally:
        main.KEY = _m10_key
        _m10_con.close()
    print("Stage 6 (M9/W6/M10) tests passed")

    # --- Stage 7 regressions: Browser CDP / Human Layer / Full Job-Hunting Parity ---
    import browser_job as _bj

    # 7.1 browser_bridge.mjs syntax + never-send-resume invariant
    _bridge_path = _repo_s6 / "browser_bridge.mjs"
    check("S7 browser_bridge.mjs exists", _bridge_path.exists())
    if _node_s6:
        _cp_br = subprocess.run([_node_s6, "--check", str(_bridge_path)],
                                capture_output=True, text=True, timeout=10)
        check("S7 browser_bridge.mjs passes node --check", _cp_br.returncode == 0)
    _bridge_src = _bridge_path.read_text(encoding="utf-8")
    check("S7 browser_bridge.mjs enforces double real-greet lock and resume guard",
          "BOBO_ALLOW_REAL_GREET" in _bridge_src and "resume_guard" in _bridge_src
          and "resumeSent: false" in _bridge_src and "checkExitGate" in _bridge_src)
    check("S7 browser_job.NEVER_SEND_RESUME is True", _bj.NEVER_SEND_RESUME is True)

    # 7.2 97-keyword preset table parity + markdown parser + 0 bare banned words
    check("S7 FALLBACK_KEYWORDS has 97 preset keywords", len(_bj.FALLBACK_KEYWORDS) == 97)
    _banned_bare = {"AI", "实习生", "新媒体", "数据标注", "AI训练师", "售前"}
    check("S7 FALLBACK_KEYWORDS has 0 bare banned words",
          not (_banned_bare & set(_bj.FALLBACK_KEYWORDS)))
    _kw_md = _TMP_ROOT / "kw_test.md"
    _kw_md.write_text(
        "# 关键词表\n## 搜索关键词\n- AI评测工程师\n- ~~禁用词~~\n- 提示词优化 # note\n"
        "## 关联词池\n- 方向_AI评测: 评测, badcase\n## 自定义硬拒词\n- 外包驻场\n",
        encoding="utf-8",
    )
    _tbl = _bj.load_keyword_table(str(_kw_md))
    check("S7 load_keyword_table parses search/anchors/custom rejects",
          _tbl["keywords"] == ["AI评测工程师", "提示词优化"]
          and _tbl["custom_hard_rejects"] == ["外包驻场"])

    # 7.3 Strict 9-category hard-reject + salary/city/edu/exp/headhunter + relevance min_score=1.0
    _good_job = {
        "title": "AI评测实习生",
        "salary": "200-250元/天",
        "tags": ["深圳", "经验不限", "大专"],
        "company": "星辰智能科技",
        "address": "深圳南山区科技园",
        "bossName": "陈女士",
        "bossTitle": "产品负责人",
        "desc": "负责大模型效果评估、badcase分析与提示词调优，欢迎大专及以上应届生。",
    }
    _ev_good = _bj.evaluate_job_strict(_good_job, kw="AI评测", min_score=1.0)
    check("S7 strict eval passes quality Shenzhen AI eval job",
          _ev_good["pass"] is True and _ev_good["verdict"] == "PASS"
          and _ev_good["relevance"]["score"] >= 1.0)
    for _lbl7, _mut in [
        ("low salary day", {"salary": "100-120元/天"}),
        ("low salary month", {"salary": "4-5K"}),
        ("non-shenzhen", {"tags": ["广州", "大专"], "address": "广州天河"}),
        ("bachelor required", {"tags": ["深圳", "本科"]}),
        ("experience 1-3y", {"tags": ["深圳", "1-3年", "大专"]}),
        ("editing", {"title": "AIGC视频剪辑专员"}),
        ("language", {"desc": "负责大模型评测，要求英语六级CET-6口语流利"}),
        ("live streaming", {"title": "AI直播中控运营"}),
        ("data labeling", {"title": "AI数据标注专员"}),
        ("fake ai trainer", {"title": "AI训练师", "desc": "负责图像拉框标注计件作业"}),
        ("new media", {"title": "小红书新媒体运营"}),
        ("BIM major", {"title": "BIM智能建造助理"}),
        ("HR", {"title": "招聘专员HRBP"}),
        ("sales/cs", {"title": "售前客服专员"}),
        ("headhunter", {"bossTitle": "人才经纪人"}),
        ("insurance", {"company": "平安人寿深圳分公司"}),
    ]:
        _j = {**_good_job, **_mut}
        _ev_bad = _bj.evaluate_job_strict(_j, kw="AI评测", min_score=1.0)
        check(f"S7 strict eval rejects {_lbl7}", _ev_bad["pass"] is False and _ev_bad["verdict"] == "REJECT")

    _irrel_job = {
        **_good_job,
        "title": "行政前台助理",
        "desc": "负责日常办公接待与会议室安排，深圳南山。",
    }
    _ev_irr = _bj.evaluate_job_strict(_irrel_job, kw="AI评测", min_score=1.0)
    check("S7 strict eval rejects/skips irrelevant role", _ev_irr["pass"] is False)

    # 7.4 Greeting validator + per-job generator retry (mocked LLM)
    _valid_g = (
        "您好，陈女士，我现在正在深圳求职，岗位要求的时间我都能接受。"
        "平时一直在做大模型效果评估、badcase梳理和提示词调优，也搭过自动化测试工作流来定位输出问题。"
        "我看岗位的要求自己能够对上，想和您聊一聊这个岗位，您看可以吗？"
    )
    check("S7 validate_greeting passes valid greeting", _bj.validate_greeting(_valid_g) == [])
    check("S7 validate_greeting catches forbidden/resume/short/no-question",
          bool(_bj.validate_greeting("你好，我精通本科技能，已发送简历。")))

    _bj_con = harness.db()
    _bj_orig_key = main.KEY
    _bj_orig_llm = main.llm_chat
    _bj_orig_gate = _bj.check_exit_gate
    _bj_orig_cdp = _bj.check_cdp_endpoint
    _bj_orig_busy = _bj.check_boss_run_busy
    _bj_orig_bridge = _bj._call_bridge
    try:
        _bj_tools = harness.make_tools(_bj_con, 909)
        for _tn in (
            "browser_check_gate", "browser_natural_action", "browser_search_jobs",
            "browser_read_job_detail", "job_screen_strict", "job_generate_greeting",
            "browser_send_greeting", "job_pipeline_run",
        ):
            check(f"S7 harness exposes {_tn}", _tn in _bj_tools)

        main.remember("平时做大模型效果评估、badcase分析与提示词调优，熟悉工作流自动化。", con=_bj_con)
        main.KEY = "s7-mock-key"
        _g_tries = {"n": 0}
        def _mock_greet_llm(messages, tools=None):
            _g_tries["n"] += 1
            if _g_tries["n"] == 1:
                return {"role": "assistant", "content": "太短不合规"}
            return {"role": "assistant", "content": _valid_g}
        main.llm_chat = _mock_greet_llm
        _gr = _bj_tools["job_generate_greeting"](_good_job)
        check("S7 job_generate_greeting retries invalid draft and passes",
              _gr.get("ok") is True and _gr.get("tries") == 2 and _gr.get("resume_sent") is False)

        # 7.5 Fail-closed exit gate & boss-run busy guard
        _bj.check_boss_run_busy = lambda: {"busy": True, "pids": [{"pid": 12345, "cmd": "node boss-run.mjs"}]}
        _bj.check_exit_gate = lambda *a, **k: {"ok": True, "code": "200", "proxy": "http://127.0.0.1:18088"}
        _bj.check_cdp_endpoint = lambda *a, **k: {"ok": True, "cdp_url": "http://127.0.0.1:9223", "browser": "Chrome"}
        _busy_res = _bj_tools["browser_search_jobs"]({"keyword": "AI评测"})
        check("S7 boss-run busy blocks browser_search_jobs",
              _busy_res.get("ok") is False and _busy_res.get("blocked") == "boss_run_active")

        _bj.check_boss_run_busy = lambda: {"busy": False, "pids": []}
        _bj.check_exit_gate = lambda *a, **k: {"ok": False, "code": "000", "proxy": "http://127.0.0.1:18088"}
        _gate_res = _bj_tools["browser_search_jobs"]({"keyword": "AI评测"})
        check("S7 failed exit gate blocks browser_search_jobs fail-closed",
              _gate_res.get("ok") is False and _gate_res.get("blocked") == "exit_gate_failed")

        # 7.6 Double-locked browser_send_greeting (dry_run + env lock) & full dry-run pipeline
        _bj.check_exit_gate = lambda *a, **k: {"ok": True, "code": "200", "proxy": "http://127.0.0.1:18088"}
        os.environ.pop("BOBO_ALLOW_REAL_GREET", None)
        _bridge_called = []
        def _mock_bridge(payload, timeout=120, cancel_event=None):
            _bridge_called.append(payload)
            act = payload.get("action")
            if act == "natural_action":
                rec = list(payload.get("recentActions") or [])
                cand = [x for x in _bj.NATURAL_ACTIONS if x not in rec][0]
                return {"ok": True, "action": cand, "recentActions": (rec + [cand])[-5:]}
            if act == "search_jobs":
                return {
                    "ok": True, "keyword": payload["keyword"], "searchMode": "type",
                    "searchStats": {"total": 1, "typed": 1, "lastMode": "type"},
                    "recentActions": ["idle_wander"], "actionsTaken": ["idle_wander"],
                    "cards": [
                        {"title": "AI评测实习生", "href": "https://www.zhipin.com/job_detail/demo1.html",
                         "salary": "200-250元/天", "tags": ["深圳", "大专"], "company": "星辰智能科技", "location": "深圳南山"},
                        {"title": "短视频剪辑实习生", "href": "https://www.zhipin.com/job_detail/demo2.html",
                         "salary": "200-250元/天", "tags": ["深圳", "大专"], "company": "某传媒", "location": "深圳南山"},
                    ],
                }
            if act == "read_job_detail":
                return {
                    "ok": True, "detail": _good_job,
                    "recentActions": ["idle_wander", "blank_hover_pause"],
                    "actionsTaken": ["blank_hover_pause"],
                }
            raise AssertionError(f"unexpected real send bridge call: {act}")
        _bj._call_bridge = _mock_bridge

        # Attempt send with dry_run=False & confirm_real_send=True but NO BOBO_ALLOW_REAL_GREET=1 -> MUST stay locked
        _locked_send = _bj_tools["browser_send_greeting"]({
            "href": "https://www.zhipin.com/job_detail/demo1.html",
            "greeting": _valid_g, "title": "AI评测实习生", "company": "星辰智能科技",
            "boss_name": "陈女士", "salary": "200-250元/天",
            "dry_run": False, "confirm_real_send": True,
        })
        check("S7 real greet stays locked without BOBO_ALLOW_REAL_GREET=1",
              _locked_send.get("ok") is True and _locked_send.get("dry_run") is True
              and _locked_send.get("sent") is False and _locked_send.get("resume_sent") is False
              and not _bridge_called)

        # Persistent 5-step non-repeating natural action window
        _seen_5 = []
        for _ in range(5):
            _na = _bj_tools["browser_natural_action"]({})
            _seen_5.append(_na["action"])
        check("S7 5 consecutive natural actions have 0 repeats", len(set(_seen_5)) == 5)

        # Full pipeline dry_run
        _pipe = _bj_tools["job_pipeline_run"]({
            "keywords": ["AI评测"], "max_keywords": 1, "max_details": 2,
            "max_greets": 1, "dry_run": True, "ignore_window": True,
        })
        check("S7 job_pipeline_run dry-run completes full chain with 0 real sends",
              _pipe.get("ok") is True and _pipe.get("dry_run") is True
              and _pipe.get("never_send_resume") is True
              and _pipe.get("cards_seen") == 2 and _pipe.get("details_read") == 1
              and _pipe.get("passed_count") == 1 and _pipe.get("greeted_count") == 0
              and _pipe.get("dry_run_previews") == 1)
    finally:
        main.KEY = _bj_orig_key
        main.llm_chat = _bj_orig_llm
        _bj.check_exit_gate = _bj_orig_gate
        _bj.check_cdp_endpoint = _bj_orig_cdp
        _bj.check_boss_run_busy = _bj_orig_busy
        _bj._call_bridge = _bj_orig_bridge
        _bj_con.close()
    print("Stage 7 (Browser CDP / Human Layer / Full Job-Hunting) tests passed")

    # --- Stage 8 regressions: Random 3-window Scheduler, boss-loop Mutex, Greeting Rules, Accept-Live ---
    import random as _rnd8
    import scheduler as _sch

    # 8.1 Multi-day randomized window distribution, non-overlap, duration/gap/kw bounds
    _rng8 = _rnd8.Random(20261226)
    _starts_seen = set()
    for _d_idx in range(30):
        _ws = _sch.build_daily_windows(now_min=0, num_windows=3, win_start_hour=9, win_end_hour=21, rng=_rng8)
        check(f"S8 day {_d_idx} generates 3 windows", len(_ws) == 3)
        for _wi, _sl in enumerate(_ws):
            _dur = _sl["end_min"] - _sl["start_min"]
            check("S8 window inside 09:00-21:00", 9 * 60 <= _sl["start_min"] < _sl["end_min"] <= 21 * 60)
            check("S8 window duration within 35-75m", 35 <= _dur <= 75 and _sl["duration_min"] == _dur)
            check("S8 window keywords within 12-20", 12 <= _sl["max_keywords"] <= 20)
            check("S8 window greets cap within 4-9", 4 <= _sl["max_greets"] <= 9)
            if _wi > 0:
                _gap = _sl["start_min"] - _ws[_wi - 1]["end_min"]
                check("S8 windows non-overlapping with >=55m rest", _gap >= 55)
        _starts_seen.add(tuple(_sl["start_min"] for _sl in _ws))
    check("S8 multi-day plans vary unpredictably (>=25/30 unique)", len(_starts_seen) >= 25)

    # 8.2 Late-day window gracefully shrinks count without overlap or <35m segment
    _late = _sch.build_daily_windows(now_min=20 * 60 + 40, num_windows=3, win_start_hour=9, win_end_hour=21, rng=_rng8)
    check("S8 late-day (<35m left) produces empty plan cleanly", _late == [])
    _skip_ws = _sch.build_daily_windows(now_min=0, num_windows=3, rng=_rnd8.Random(7), skip_prob=0.5)
    check("S8 random skip_prob keeps at least 1 enabled slot", any(_sl["enabled"] for _sl in _skip_ws))

    # 8.3 Greeting extra rules (semicolon, interview invite, youth station, cliche, edu path)
    _g_base = (
        "您好，陈女士，我现在正在深圳求职，岗位要求的时间我都能接受。"
        "平时一直在做大模型效果评估和提示词调优，也搭过自动化评测工作流来回归验证输出质量。"
        "我看岗位的要求自己能够对上，想和您聊一聊这个岗位，您看可以吗？"
    )
    check("S8 greeting_quality_report passes clean greeting",
          _bj.greeting_quality_report(_g_base)["ok"] is True)
    for _bad_lbl, _bad_txt in [
        ("semicolon", _g_base.replace("，也", "；也")),
        ("interview invite", _g_base.replace("聊一聊", "发个面试邀请聊")),
        ("youth station", _g_base.replace("深圳求职", "深圳住青年驿站求职")),
        ("cliche", _g_base.replace("自己能够对上", "恰好对我胃口")),
        ("cliche2", _g_base.replace("自己能够对上", "沟通不怵")),
        ("edu path", _g_base.replace("平时", "平时专升本")),
    ]:
        check(f"S8 validate_greeting rejects {_bad_lbl}", bool(_bj.validate_greeting(_bad_txt)))

    # 8.4 Persistence anti-replan, cross-day auto-new, atomic anti-double-run, mutex skip, status query, accept-live dry-run
    _s8_con = harness.db()
    _s8_orig_gate = _bj.check_exit_gate
    _s8_orig_cdp = _bj.check_cdp_endpoint
    _s8_orig_busy = _bj.check_boss_run_busy
    _s8_orig_allow = os.environ.get("BOBO_ALLOW_REAL_GREET")
    try:
        os.environ.pop("BOBO_ALLOW_REAL_GREET", None)
        _p1 = _sch.get_or_create_daily_plan(_s8_con, day="2099-01-01", rng=_rnd8.Random(101))
        _p1_again = _sch.get_or_create_daily_plan(_s8_con, day="2099-01-01", rng=_rnd8.Random(999))
        check("S8 same-day plan persisted and not re-randomized on restart",
              _p1["created"] is True and _p1_again["created"] is False
              and [(s["start_min"], s["end_min"], s["max_keywords"]) for s in _p1["slots"]]
                  == [(s["start_min"], s["end_min"], s["max_keywords"]) for s in _p1_again["slots"]])
        _p2 = _sch.get_or_create_daily_plan(_s8_con, day="2099-01-02", rng=_rnd8.Random(102))
        check("S8 cross-day creates fresh plan automatically",
              _p2["created"] is True and _p2["day"] == "2099-01-02"
              and [(s["start_min"], s["end_min"]) for s in _p2["slots"]]
                  != [(s["start_min"], s["end_min"]) for s in _p1["slots"]])

        # Switch & status query
        _sch.set_scheduler_enabled(_s8_con, True)
        _st_q = _sch.get_scheduler_status(_s8_con, day="2099-01-01", include_probes=False)
        check("S8 status query reports enabled, 3 slots, pending=3, safety_cap_is_not_target",
              _st_q["ok"] is True and _st_q["enabled"] is True
              and _st_q["slot_count"] == 3 and _st_q["pending_count"] == 3
              and _st_q["safety_cap_is_not_target"] is True and _st_q["today_greeted"] == 0)

        # Mutex skip when boss-loop/boss-run is busy
        _bj.check_boss_run_busy = lambda: {"busy": True, "pids": [{"pid": 99999, "cmd": "node boss-loop.mjs"}], "locks": []}
        _bj.check_exit_gate = lambda *a, **k: {"ok": True, "code": "200", "proxy": "http://127.0.0.1:18088"}
        _bj.check_cdp_endpoint = lambda *a, **k: {"ok": True, "cdp_url": "http://127.0.0.1:9223", "browser": "Chrome"}
        _pipe_called = {"n": 0}
        def _fake_pipe(args):
            _pipe_called["n"] += 1
            return {"ok": True, "dry_run": True, "stop_reason": "mock", "kws_checked": 1, "details_read": 1, "passed_count": 1, "greeted_count": 0}
        _busy_skip = _sch.run_slot(_s8_con, day="2099-01-01", slot_id=1, dry_run=True, pipeline_fn=_fake_pipe)
        check("S8 busy boss-loop skips slot without calling pipeline",
              _busy_skip.get("skipped") is True and _busy_skip.get("blocked") == "boss_run_active"
              and _pipe_called["n"] == 0)

        # Exit gate fail-closed skips slot 2
        _bj.check_boss_run_busy = lambda: {"busy": False, "pids": [], "locks": []}
        _bj.check_exit_gate = lambda *a, **k: {"ok": False, "code": "000", "proxy": "http://127.0.0.1:18088"}
        _gate_skip = _sch.run_slot(_s8_con, day="2099-01-01", slot_id=2, dry_run=True, pipeline_fn=_fake_pipe)
        check("S8 failed exit gate skips slot without calling pipeline",
              _gate_skip.get("skipped") is True and _gate_skip.get("blocked") == "exit_gate_failed"
              and _pipe_called["n"] == 0)

        # Run slot 3 once, second attempt must NOT double-run
        _bj.check_exit_gate = lambda *a, **k: {"ok": True, "code": "200", "proxy": "http://127.0.0.1:18088"}
        _run_ok = _sch.run_slot(_s8_con, day="2099-01-01", slot_id=3, dry_run=True, pipeline_fn=_fake_pipe)
        _run_dup = _sch.run_slot(_s8_con, day="2099-01-01", slot_id=3, dry_run=True, pipeline_fn=_fake_pipe)
        _st_after = _sch.get_scheduler_status(_s8_con, day="2099-01-01", include_probes=False)
        check("S8 slot executes once and rejects duplicate run",
              _run_ok.get("ok") is True and _run_dup.get("skipped") is True
              and _pipe_called["n"] == 1
              and _st_after["done_count"] == 1 and _st_after["skipped_count"] == 2
              and _st_after["pending_count"] == 0)

        # accept_live default dry-run & lock enforcement (never opens browser or sends resume)
        _al_dry = _sch.accept_live(_s8_con, max_greets=99, live=False, browse=False, pipeline_fn=_fake_pipe)
        _al_locked = _sch.accept_live(_s8_con, max_greets=2, live=True, browse=False, pipeline_fn=_fake_pipe)
        check("S8 accept_live clamps max_greets<=2, stays dry_run without env lock, never calls pipeline",
              _al_dry["ok"] is True and _al_dry["mode"] == "dry_run"
              and _al_dry["segment"]["max_greets"] == 2
              and _al_dry["never_send_resume"] is True
              and _al_locked["mode"] == "dry_run"
              and _al_locked["locks"]["env_allow_real_greet"] is False
              and _pipe_called["n"] == 1)

        # Harness tool registration + /api/state exposure
        _s8_tools = harness.make_tools(_s8_con, 910)
        for _tn8 in ("job_schedule_plan", "job_schedule_status", "job_schedule_control",
                     "job_schedule_run_slot", "job_accept_live"):
            check(f"S8 harness exposes {_tn8}", _tn8 in _s8_tools)
        _s8_tok = os.environ.get("AGENT_TOKEN")
        os.environ["AGENT_TOKEN"] = "s8-tok"
        _s8_srv, _s8_port = _run_server(harness.Handler)
        try:
            _st8, _raw8 = _http_req(_s8_port, "GET", "/api/state", headers={"X-Agent-Token": "s8-tok"})
            _j8 = json.loads(_raw8)
            check("S8 /api/state exposes tools list and dailySchedule",
                  _st8 == 200 and "job_accept_live" in (_j8.get("tools") or [])
                  and "job_schedule_status" in (_j8.get("tools") or [])
                  and isinstance(_j8.get("dailySchedule"), dict))
        finally:
            _s8_srv.shutdown(); _s8_srv.server_close()
            if _s8_tok is None:
                os.environ.pop("AGENT_TOKEN", None)
            else:
                os.environ["AGENT_TOKEN"] = _s8_tok

        # Sync script exists and avoids hardcoded remote data path
        _sync_sh = _repo_s6 / "deploy" / "sync-demo.sh"
        check("S8 deploy/sync-demo.sh exists without rm or hardcoded data path",
              _sync_sh.exists() and ("/data/" + "agent") not in _sync_sh.read_text(encoding="utf-8")
              and "rm " not in _sync_sh.read_text(encoding="utf-8"))
    finally:
        _bj.check_exit_gate = _s8_orig_gate
        _bj.check_cdp_endpoint = _s8_orig_cdp
        _bj.check_boss_run_busy = _s8_orig_busy
        if _s8_orig_allow is None:
            os.environ.pop("BOBO_ALLOW_REAL_GREET", None)
        else:
            os.environ["BOBO_ALLOW_REAL_GREET"] = _s8_orig_allow
        _s8_con.close()
    print("Stage 8 (Random Scheduler / boss-loop Mutex / Greeting Rules / Accept-Live) tests passed")
finally:
    for _k, _v in _ORIG_MAIN.items():
        setattr(main, _k, _v)
    main.BASE = _ORIG_MAIN['BASE']
    main.EVAL = _ORIG_MAIN['EVAL']
    main.USAGE = _ORIG_MAIN['USAGE']
    main.KEY = _ORIG_MAIN['KEY']
    main.DAILY_TOKEN_CAP = _ORIG_MAIN['DAILY_TOKEN_CAP']
    main.llm_chat = _ORIG_MAIN['llm_chat']
    harness.BASE = _ORIG_HARNESS['BASE']
    harness.DB = _ORIG_HARNESS['DB']
    harness.WORK = _ORIG_HARNESS['WORK']
    harness.ALLOWED_HOSTS.clear(); harness.ALLOWED_HOSTS.update(_ORIG_HARNESS_HOSTS)
    _app_early.DB = _ORIG_APP['DB']
    _app_early.ALLOWED_HOSTS.clear()
    _app_early.ALLOWED_HOSTS.update(_ORIG_APP['ALLOWED_HOSTS'])
    os.environ.clear(); os.environ.update(_ORIG_ENV)
    for _k in ("OPENCODE_GO_KEY", "OPENAI_KEY", "AWS_ACCESS_KEY_ID",
               "AGENT_TOKEN", "LLM_API_KEY"):
        if _ORIG_ENV.get(_k) is None:
            os.environ.pop(_k, None)
        else:
            os.environ[_k] = _ORIG_ENV[_k]
    sys.path[:] = _ORIG_SYS_PATH
    try:
        os.chdir(_ORIG_CWD)
    except OSError:
        pass
