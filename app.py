#!/usr/bin/env python3
"""Web UI + editable SQLite database for job-screen-agent. Zero dependencies.

Run:  python3 app.py            -> http://127.0.0.1:8765
      python3 app.py --port 9000 --host 0.0.0.0
      python3 verify.py         -> one-shot self-verification (all gates)

Everything a user can change lives in agent.db (SQLite): screening keywords,
hard-reject list, memory notes, scheduled tasks and every evaluated job. Edit
them in the browser; no code or config files to touch. Without an LLM key the
keyword screening still works; with a key the agent gives a semantic verdict.
Memory uses FTS5 external-content triggers for Chinese/English keyword recall
（记忆 FTS5）.
The shell tool lives in harness.py (strict per-command option allow-list /
逐命令选项白名单 inside the workspace; not a full OS sandbox); --live model
grading is 未实跑 in offline/no-key environments (no network).
Set AGENT_TOKEN to require X-Agent-Token on every /api/* request (hmac
compare_digest); the page has a token field and sends it automatically.
Non-loopback hosts require a non-blank token. Requests with an allow-listed
loopback Host/same-origin check (Host/Origin -> 403 before token -> 401) are
enforced by both harness.py and app.py.
"""
import argparse, errno, hmac, json, os, socket, sqlite3, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import main as agent

DB = Path(__file__).parent / "agent.db"
ALLOWED_HOSTS = set()

def db():
    con = sqlite3.connect(DB, timeout=10)
    agent._chmod_private(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, ts INTEGER, text TEXT,
        verdict TEXT, hits TEXT, rejects TEXT, note TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS memory(id INTEGER PRIMARY KEY, ts INTEGER, note TEXT);
    CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY, ts INTEGER,
        every_min INTEGER, task TEXT, last_run INTEGER, enabled INTEGER DEFAULT 1);
    """)
    for key, default in (("keywords", agent.KEYWORDS), ("hard_reject", agent.HARD_REJECT)):
        con.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (key, json.dumps(default, ensure_ascii=False)))
    con.commit()
    agent._ensure_memory_schema(con)
    return con

def _allowed_host_names():
    hosts = {"127.0.0.1", "localhost", "::1"}
    hosts.update(h.strip().lower() for h in
                 os.environ.get("AGENT_ALLOWED_HOSTS", "").split(",") if h.strip())
    hosts.update(h.strip().lower() for h in ALLOWED_HOSTS if h)
    return hosts

def _host_name(header):
    try:
        parsed = urlparse("//" + (header or "").strip())
        return (parsed.hostname or "").lower()
    except Exception:
        return ""

def _host_allowed(header):
    name = _host_name(header)
    return bool(name) and name in _allowed_host_names()

def _request_origin_allowed(handler):
    host_header = handler.headers.get("Host", "")
    if not _host_allowed(host_header):
        return False
    origin = handler.headers.get("Origin", "")
    if origin:
        op = urlparse(origin)
        if op.scheme not in ("http", "https"):
            return False
        if op.netloc.lower() != host_header.strip().lower():
            return False
        if not _host_allowed(op.netloc):
            return False
    return True

def get_list(con, key):
    row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else []

def screen(con, text):
    r = agent.evaluate_job(text, get_list(con, "keywords"), get_list(con, "hard_reject"))
    return r["verdict"], r["hits"], r["rejects"]

PAGE = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>岗位筛选 Agent</title>
<style>
body{font-family:system-ui,sans-serif;max-width:720px;margin:0 auto;padding:20px 16px;color:#1c1c28;background:#fafaff}
h1{font-size:22px} h2{font-size:16px;margin-top:28px}
textarea,input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #d8d8e8;border-radius:10px;font-size:14px}
button{padding:10px 18px;border:none;border-radius:10px;background:#6c5ce7;color:#fff;font-size:15px;cursor:pointer}
button.ghost{background:#eceaff;color:#4433aa;padding:6px 12px;font-size:13px}
.card{background:#fff;border:1px solid #e4e4f2;border-radius:14px;padding:14px;margin:10px 0}
.PASS{color:#1d9e63;font-weight:700}.REJECT{color:#e5484d;font-weight:700}.SKIP{color:#e8930c;font-weight:700}
small{color:#888} .row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
</style></head><body>
<h1>岗位筛选 Agent</h1><p id="backRow"><a href="/">← 回聊天窗口</a></p>
<div id="standaloneNotice" class="card" style="display:none"></div>
<p class="row"><small id="mode"></small><input id="token" type="password" placeholder="访问令牌(可选)" style="max-width:180px"></p>
<textarea id="jd" rows="4" placeholder="粘贴岗位描述，例如：AI评测实习生 深圳南山 大模型评测与提示词优化 180元/天"></textarea>
<p class="row"><button id="go">评估这个岗位</button>
<label><input type="checkbox" id="useLlm" style="width:auto"> 用模型给书面结论（需密钥）</label></p>
<div id="out"></div>

<h2>筛选规则（可编辑，保存即生效）</h2>
<div class="card"><b>对口关键词</b>（每行一个）<textarea id="kw" rows="6"></textarea>
<p><b>硬拒清单</b>（每行一个）</p><textarea id="rej" rows="4"></textarea>
<p><button class="ghost" id="saveRules">保存规则</button> <small id="ruleMsg"></small></p></div>

<h2>定时任务（最短 5 分钟）</h2>
<div class="card"><div id="sched"></div>
<p class="row"><input id="schedTask" placeholder="定时任务内容" style="flex:1">
<input id="schedEvery" type="number" min="5" value="60" style="width:90px">
<button class="ghost" id="addSched">添加</button></p></div>

<h2>记忆（可编辑）</h2>
<div class="card"><div id="mem"></div>
<p class="row"><input id="newMem" placeholder="加一条记忆" style="flex:1">
<button class="ghost" id="addMem">添加</button></p></div>

<h2>评估历史</h2><div id="hist"></div>

<script>
const $=id=>document.getElementById(id);const esc=t=>String(t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tokEl=$('token');tokEl.value=localStorage.getItem('agentToken')||'';
tokEl.onchange=()=>{localStorage.setItem('agentToken',tokEl.value.trim());load().catch(e=>{$('mode').textContent='加载失败：'+e.message+'（请检查访问令牌）';});};
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',
 headers:{'Content-Type':'application/json','X-Agent-Token':localStorage.getItem('agentToken')||''},
 body:body?JSON.stringify(body):undefined});let j={};try{j=await r.json();}catch(e){}
 if(!r.ok){throw new Error(j.error||('HTTP '+r.status));}return j;}
const isMounted=location.pathname==='/rules';
if(!isMounted){$('backRow').style.display='none';$('standaloneNotice').style.display='block';
 $('standaloneNotice').textContent='当前为规则与记忆独立页；需聊天窗口、在线模型配置与后台定时任务执行请运行 python3 harness.py';}
async function load(){
 const s=await api('/api/state');
 $('mode').textContent=s.hasKey?'模型已接入：可勾选书面结论':(isMounted?'未填密钥：关键词筛选可用，可返回聊天窗口配置密钥并保存':'未填密钥：关键词筛选可用，填 .env 后重启或运行 python3 harness.py 配置密钥');
 $('kw').value=s.keywords.join('\\n'); $('rej').value=s.hard_reject.join('\\n');
 $('sched').innerHTML=(s.schedules||[]).map(x=>`<p class="row"><span style="flex:1">#${Number(x.id)} 每 ${Number(x.every_min)} 分钟：${esc(x.task)} ${x.enabled?'（启用）':'（暂停）'}</span>
  <button class="ghost" onclick="pauseSched(${Number(x.id)},${x.enabled?0:1})">${x.enabled?'暂停':'恢复'}</button>
  <button class="ghost" onclick="delSched(${Number(x.id)})">删</button></p>`).join('')||'<small>暂无定时任务</small>';
 $('mem').innerHTML=s.memory.map(m=>`<p class="row"><span style="flex:1">${esc(m.note)}</span>
  <button class="ghost" onclick="delMem(${Number(m.id)})">删</button></p>`).join('')||'<small>暂无记忆</small>';
 $('hist').innerHTML=s.jobs.map(j=>`<div class="card"><span class="${esc(j.verdict)}">${esc(j.verdict)}</span>
  <small>${new Date(j.ts*1000).toLocaleString()}</small><br>${esc(j.text)}
  <br><small>命中：${esc(j.hits.join('、'))||'无'}；硬拒：${esc(j.rejects.join('、'))||'无'}</small>
  ${j.note?`<br>${esc(j.note)}`:''}
  <p><button class="ghost" onclick="delJob(${Number(j.id)})">删除这条</button></p></div>`).join('')||'<small>暂无记录</small>';
}
async function delMem(id){try{await api('/api/memory/delete',{id});await load();}catch(e){alert(e.message);}}
async function delJob(id){try{await api('/api/jobs/delete',{id});await load();}catch(e){alert(e.message);}}
async function pauseSched(id,enabled){try{await api('/api/schedules/pause',{id,enabled});await load();}catch(e){alert(e.message);}}
async function delSched(id){try{await api('/api/schedules/delete',{id});await load();}catch(e){alert(e.message);}}
$('addSched').onclick=async()=>{try{await api('/api/schedules/add',{task:$('schedTask').value.trim(),every_min:Number($('schedEvery').value)});$('schedTask').value='';await load();}catch(e){alert(e.message);}};
$('go').onclick=async()=>{const text=$('jd').value.trim();if(!text)return;
 $('out').innerHTML='<div class="card">评估中…</div>';
 try{const r=await api('/api/evaluate',{text,useLlm:$('useLlm').checked});
 $('out').innerHTML=`<div class="card"><span class="${esc(r.verdict)}">${esc(r.verdict)}</span>
  <br><small>命中：${esc(r.hits.join('、'))||'无'}；硬拒：${esc(r.rejects.join('、'))||'无'}</small>
  ${r.note?`<br>${esc(r.note)}`:''}</div>`;await load();}catch(e){$('out').innerHTML='<div class="card">出错：'+esc(e.message)+'</div>';}};
$('saveRules').onclick=async()=>{try{await api('/api/rules',{
 keywords:$('kw').value.split('\\n').map(x=>x.trim()).filter(Boolean),
 hard_reject:$('rej').value.split('\\n').map(x=>x.trim()).filter(Boolean)});
 $('ruleMsg').textContent='已保存';await load();}catch(e){$('ruleMsg').textContent='保存失败：'+e.message;}};
$('addMem').onclick=async()=>{const note=$('newMem').value.trim();if(!note)return;
 try{await api('/api/memory/add',{note});$('newMem').value='';await load();}catch(e){alert(e.message);}};
load().catch(e=>{$('mode').textContent='加载失败：'+e.message+'（请检查访问令牌）';});
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def setup(self):
        super().setup()
        try:
            self.connection.settimeout(15)
        except OSError:
            pass
    def open_db(self):
        return db()
    def send_body(self, body, ctype, status=200):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(body)
    def send_json(self, obj, status=200):
        self.send_body(json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)
    def send_error_json(self, status, msg):
        self.send_json({"error": msg}, status)
    def _auth_ok(self):
        token = os.environ.get("AGENT_TOKEN", "").strip()
        if not token:
            return True
        provided = self.headers.get("X-Agent-Token", "")
        return hmac.compare_digest(provided.encode("utf-8"), token.encode("utf-8"))
    def _read_json_body(self):
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len) if raw_len not in (None, "") else 0
        except (ValueError, TypeError):
            self.send_error_json(400, "bad content-length"); return None
        if length < 0:
            self.send_error_json(400, "negative content-length"); return None
        if length > 200000:
            self.send_error_json(413, "body too large"); return None
        try:
            raw = self.rfile.read(length) or b"{}"
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("body must be a JSON object")
        except socket.timeout:
            self.send_error_json(408, "request timeout"); return None
        except Exception:
            self.send_error_json(400, "bad json"); return None
        return data
    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/api/") and not _request_origin_allowed(self):
            self.send_error_json(403, "forbidden host/origin"); return
        if path.startswith("/api/") and not self._auth_ok():
            self.send_error_json(401, "unauthorized"); return
        if path == "/api/state":
            con = self.open_db()
            try:
                self.send_json({
                    "hasKey": bool(agent.KEY),
                    "model": agent.MODEL,
                    "keywords": get_list(con, "keywords"),
                    "hard_reject": get_list(con, "hard_reject"),
                    "memory": [dict(r) for r in con.execute("SELECT * FROM memory ORDER BY id DESC LIMIT 50")],
                    "jobs": [{**dict(r), "hits": json.loads(r["hits"]), "rejects": json.loads(r["rejects"])}
                             for r in con.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 50")],
                    "schedules": [dict(r) for r in con.execute("SELECT id,every_min,task,enabled,last_run FROM schedules ORDER BY id DESC")],
                })
            finally:
                con.close()
        elif path.startswith("/api/"):
            self.send_error_json(404, "unknown path")
        elif path in ("/", "/index.html"):
            self.send_body(PAGE.encode(), "text/html; charset=utf-8")
        else:
            self.send_error_json(404, "not found")
    def do_POST(self):
        if not _request_origin_allowed(self):
            self.send_error_json(403, "forbidden host/origin"); return
        if not self._auth_ok():
            self.send_error_json(401, "unauthorized"); return
        data = getattr(self, "_data", None)
        if data is None:
            data = self._read_json_body()
            if data is None:
                return
        path = urlparse(self.path).path
        con = self.open_db()
        try:
            if path == "/api/evaluate":
                raw_text = data.get("text")
                if not isinstance(raw_text, str) or not raw_text.strip():
                    self.send_error_json(400, "empty text"); return
                text = raw_text.strip()
                kw, rej = get_list(con, "keywords"), get_list(con, "hard_reject")
                note = ""
                semantic = None
                if data.get("useLlm") and agent.KEY:
                    try:
                        sem = agent.evaluate_job_semantic(text, kw, rej)
                        verdict = sem.get("verdict")
                        if verdict not in ("PASS", "SKIP", "REJECT"):
                            raise ValueError("invalid semantic verdict")
                        hits = sem.get("hits", [])
                        rejects = sem.get("rejects", [])
                        semantic = sem.get("semantic")
                        reason = (semantic or {}).get("reason", "") if isinstance(semantic, dict) else ""
                        note = f"模型结论：{verdict}；依据：{reason}" if reason else f"模型结论：{verdict}"
                    except Exception as e:
                        r = agent.evaluate_job(text, kw, rej)
                        verdict, hits, rejects = r["verdict"], r["hits"], r["rejects"]
                        note = f"模型调用失败（{agent.redact_text(str(e))}），以上为关键词判定。"
                else:
                    r = agent.evaluate_job(text, kw, rej)
                    verdict, hits, rejects = r["verdict"], r["hits"], r["rejects"]
                    if data.get("useLlm") and not agent.KEY:
                        note = "未配置模型密钥，以上为关键词判定。"
                con.execute("INSERT INTO jobs(ts,text,verdict,hits,rejects,note) VALUES(?,?,?,?,?,?)",
                            (int(time.time()), text, verdict,
                             json.dumps(hits, ensure_ascii=False),
                             json.dumps(rejects, ensure_ascii=False), note))
                con.commit()
                self.send_json({"verdict": verdict, "hits": hits, "rejects": rejects,
                                "note": note, "semantic": semantic})
            elif path == "/api/rules":
                for key in ("keywords", "hard_reject"):
                    vals = data.get(key, [])
                    if not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
                        self.send_error_json(400, f"{key} must be a list of strings"); return
                    vals = [x.strip() for x in vals if x.strip()]
                    con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",
                                (key, json.dumps(vals, ensure_ascii=False)))
                con.commit(); self.send_json({"ok": True})
            elif path == "/api/memory/add":
                note = data.get("note")
                if not isinstance(note, str) or not note.strip():
                    self.send_error_json(400, "empty note"); return
                agent.remember(note, con=con)
                self.send_json({"ok": True})
            elif path == "/api/memory/delete":
                try: mid = int(data.get("id"))
                except (TypeError, ValueError):
                    self.send_error_json(400, "bad id"); return
                res = agent.delete_memory(mid, con=con)
                if not res.get("found"):
                    self.send_error_json(404, "no such memory"); return
                self.send_json({"ok": True, **res})
            elif path == "/api/jobs/delete":
                try: jid = int(data.get("id"))
                except (TypeError, ValueError):
                    self.send_error_json(400, "bad id"); return
                cur = con.execute("DELETE FROM jobs WHERE id=?", (jid,)); con.commit()
                if not cur.rowcount:
                    self.send_error_json(404, "no such job"); return
                self.send_json({"ok": True})
            elif path == "/api/schedules/add":
                task = data.get("task")
                if not isinstance(task, str) or not task.strip():
                    self.send_error_json(400, "empty task"); return
                try:
                    every = max(5, int(data.get("every_min", 5)))
                except (TypeError, ValueError):
                    self.send_error_json(400, "bad every_min"); return
                now = int(time.time())
                cur = con.execute(
                    "INSERT INTO schedules(ts,every_min,task,last_run,enabled) VALUES(?,?,?,?,1)",
                    (now, every, task.strip(), now))
                con.commit()
                self.send_json({"ok": True, "id": cur.lastrowid, "every_min": every})
            elif path == "/api/schedules/pause":
                try:
                    sid = int(data.get("id"))
                    enabled = 1 if int(data.get("enabled")) else 0
                except (TypeError, ValueError):
                    self.send_error_json(400, "bad id/enabled"); return
                cur = con.execute("UPDATE schedules SET enabled=? WHERE id=?", (enabled, sid))
                con.commit()
                if not cur.rowcount:
                    self.send_error_json(404, "no such schedule"); return
                self.send_json({"ok": True, "id": sid, "enabled": enabled})
            elif path == "/api/schedules/delete":
                try:
                    sid = int(data.get("id"))
                except (TypeError, ValueError):
                    self.send_error_json(400, "bad id"); return
                cur = con.execute("DELETE FROM schedules WHERE id=?", (sid,))
                con.commit()
                if not cur.rowcount:
                    self.send_error_json(404, "no such schedule"); return
                self.send_json({"ok": True, "deleted": sid})
            else:
                self.send_error_json(404, "unknown path")
        finally:
            con.close()

class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    max_workers = 32

    def __init__(self, *args, **kwargs):
        self._sem = threading.Semaphore(self.max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        self._sem.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--open", action="store_true", help="open browser automatically")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("AGENT_TOKEN", "").strip():
        raise SystemExit("AGENT_TOKEN is required when binding to a non-loopback host")
    if args.host not in ("0.0.0.0", "::", ""):
        ALLOWED_HOSTS.add(args.host)
    db().close()
    try:
        srv = BoundedThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            raise SystemExit(f"端口 {args.port} 已被占用，请改用其他端口，例如：python3 app.py --port {args.port + 1}")
        raise
    url = f"http://{args.host}:{args.port}"
    print(f"岗位筛选 Agent 已启动：{url}  (Ctrl+C 停止)")
    if args.open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    srv.serve_forever()
