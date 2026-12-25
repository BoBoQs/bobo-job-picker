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
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#f4f5f8">
<title>规则与记忆 · Job Agent</title>
<style>
:root{
 --bg:#f4f5f8;--ink:#12151c;--ink-2:#495060;--ink-3:#8790a0;
 --accent:#2f54eb;--accent-d:#2243cf;--accent-soft:rgba(47,84,235,.09);--accent-ring:rgba(47,84,235,.22);
 --danger:#c83e3b;--danger-soft:rgba(200,62,59,.08);
 --hairline:rgba(18,21,28,.07);
 --glass:linear-gradient(180deg,rgba(255,255,255,.84) 0%,rgba(255,255,255,.66) 100%);
 --glass-card:rgba(255,255,255,.86);
 --glass-shadow:0 0 0 1px rgba(18,21,28,.055),0 12px 32px -8px rgba(18,21,28,.085),inset 0 1px 0 rgba(255,255,255,.94);
 --card-shadow:0 0 0 1px rgba(18,21,28,.05),0 6px 20px -6px rgba(18,21,28,.055),inset 0 1px 0 rgba(255,255,255,.9);
 --spring:cubic-bezier(.22,1,.36,1);
 --dur:480ms;--dur-fast:220ms;
 --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;
}
@supports (transition-timing-function:linear(0,1)){
 :root{--spring:linear(0,0.22 6%,0.43 13%,0.62 21%,0.77 30%,0.87 41%,0.94 54%,0.98 69%,0.996 84%,1);}
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{
 margin:0;min-height:100dvh;color:var(--ink);
 font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Hiragino Sans GB","Microsoft YaHei",system-ui,sans-serif;
 -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;
 background:
  radial-gradient(640px 320px at 50% -8%,rgba(47,84,235,.065) 0%,transparent 72%),
  var(--bg);
}
button,input,textarea{font:inherit;color:inherit}
button{cursor:pointer;border:none;background:none;padding:0}
svg{display:block;flex:none}

.top-wrap{
 position:sticky;top:0;z-index:20;
 padding:calc(10px + env(safe-area-inset-top)) 12px 0;
}
header{
 max-width:740px;margin:0 auto;height:52px;padding:0 10px;
 display:flex;align-items:center;gap:8px;border-radius:18px;
 background:var(--glass);
 backdrop-filter:blur(26px) saturate(1.85);-webkit-backdrop-filter:blur(26px) saturate(1.85);
 border:1px solid rgba(255,255,255,.78);
 box-shadow:var(--glass-shadow);
}
#backRow{margin:0;flex:none}
.back-btn{
 width:34px;height:34px;border-radius:11px;display:grid;place-items:center;
 color:var(--ink-2);text-decoration:none;
 transition:background var(--dur-fast) var(--spring),color var(--dur-fast) var(--spring),transform var(--dur-fast) var(--spring);
}
.back-btn:hover{background:rgba(18,21,28,.055);color:var(--ink)}
.back-btn:active{transform:scale(.92)}
.head-title{min-width:0;margin-right:auto;display:flex;flex-direction:column;gap:1px}
.head-title h1{margin:0;font-size:15px;font-weight:650;letter-spacing:-.015em;line-height:1.15}
#mode{
 font-size:11.5px;color:var(--ink-3);line-height:1.2;
 display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
#mode::before{content:"";width:5.5px;height:5.5px;border-radius:50%;background:#a8b0be;flex:none;transition:background var(--dur) var(--spring)}
#mode[data-state="ready"]::before{background:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
#mode[data-state="ready"]{color:var(--ink-2)}
#token{
 width:112px;padding:7px 10px;border-radius:11px;font-size:12.5px;outline:none;
 background:rgba(18,21,28,.045);border:1px solid transparent;color:var(--ink);
 transition:background var(--dur-fast) var(--spring),border-color var(--dur-fast) var(--spring),box-shadow var(--dur-fast) var(--spring);
}
#token:focus{background:#fff;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}

main{
 max-width:740px;margin:0 auto;
 padding:18px 14px calc(36px + env(safe-area-inset-bottom));
 display:flex;flex-direction:column;gap:22px;
}
section{display:flex;flex-direction:column;gap:10px}
h2{
 margin:0;padding:0 4px;font-size:13px;font-weight:600;color:var(--ink-3);
 letter-spacing:.03em;
}
.card{
 background:var(--glass-card);border:1px solid rgba(255,255,255,.86);
 border-radius:20px;padding:15px;box-shadow:var(--card-shadow);
 animation:springIn var(--dur) var(--spring) both;
}
#standaloneNotice{font-size:13px;color:var(--ink-2);line-height:1.6}

textarea,input[type="text"],input[type="number"],.field{
 width:100%;padding:10px 12px;border-radius:13px;font-size:14px;line-height:1.55;outline:none;
 background:rgba(244,245,248,.82);border:1px solid var(--hairline);color:var(--ink);
 transition:border-color var(--dur-fast) var(--spring),box-shadow var(--dur-fast) var(--spring),background var(--dur-fast) var(--spring);
}
textarea{resize:vertical}
textarea:focus,input:focus{background:#fff;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.field-label{display:block;font-size:12.5px;font-weight:600;color:var(--ink-2);margin:0 0 6px 2px}
.rules-grid{display:grid;grid-template-columns:1fr;gap:12px}

.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.bar{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-top:12px}

.btn-primary{
 padding:9px 18px;border-radius:12px;font-size:13.5px;font-weight:600;
 background:var(--accent);color:#fff;
 box-shadow:0 8px 18px -5px rgba(47,84,235,.42);
 transition:background var(--dur-fast) var(--spring),transform var(--dur-fast) var(--spring);
}
.btn-primary:hover{background:var(--accent-d)}
.btn-primary:active{transform:scale(.96)}

button.ghost{
 padding:7px 12px;border-radius:10px;font-size:12.5px;font-weight:500;
 background:rgba(18,21,28,.055);color:var(--ink-2);
 transition:background var(--dur-fast) var(--spring),color var(--dur-fast) var(--spring),transform var(--dur-fast) var(--spring);
}
button.ghost:hover{background:rgba(18,21,28,.09);color:var(--ink)}
button.ghost:active{transform:scale(.95)}
button.ghost.danger:hover{background:var(--danger-soft);color:var(--danger)}

.toggle{
 display:inline-flex;align-items:center;gap:8px;font-size:13px;color:var(--ink-2);cursor:pointer;user-select:none;
}
.toggle input{
 appearance:none;-webkit-appearance:none;width:36px;height:21px;border-radius:999px;margin:0;padding:0;
 background:rgba(18,21,28,.14);border:none;position:relative;cursor:pointer;flex:none;
 transition:background var(--dur-fast) var(--spring);
}
.toggle input::after{
 content:"";position:absolute;top:2.5px;left:2.5px;width:16px;height:16px;border-radius:50%;
 background:#fff;box-shadow:0 2px 6px rgba(18,21,28,.22);
 transition:transform var(--dur) var(--spring);
}
.toggle input:checked{background:var(--accent)}
.toggle input:checked::after{transform:translateX(15px)}

.list{display:flex;flex-direction:column}
.list-item{
 display:flex;align-items:center;gap:10px;padding:10px 2px;
 border-bottom:1px solid var(--hairline);font-size:13.5px;line-height:1.5;
}
.list-item:first-child{padding-top:2px}
.list-item:last-child{border-bottom:none;padding-bottom:2px}
.list-main{flex:1;min-width:0;word-break:break-word;color:var(--ink)}
.list-meta{font-size:12px;color:var(--ink-3);font-family:var(--mono)}
.empty-note{font-size:13px;color:var(--ink-3);padding:4px 2px}

.badge{
 display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;
 font-size:12px;font-weight:650;letter-spacing:.03em;
}
.PASS{color:var(--accent);background:var(--accent-soft)}
.REJECT{color:var(--danger);background:var(--danger-soft)}
.SKIP{color:var(--ink-2);background:rgba(18,21,28,.065)}

.job-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.job-text{font-size:14px;line-height:1.6;color:var(--ink);margin:0 0 8px;word-break:break-word}
.job-meta{font-size:12.5px;color:var(--ink-3);line-height:1.55}
.job-note{margin-top:8px;padding:8px 11px;border-radius:11px;background:rgba(244,245,248,.85);font-size:13px;color:var(--ink-2);line-height:1.55}
.job-foot{margin-top:10px;display:flex;justify-content:flex-end}
#out .card{margin-top:10px}
#hist{display:flex;flex-direction:column;gap:10px}
#ruleMsg{font-size:12.5px;color:var(--accent);font-weight:500}
.add-row{display:flex;gap:8px;align-items:center;margin-top:12px;padding-top:12px;border-top:1px solid var(--hairline)}
.add-row input{margin:0}
#schedEvery{width:76px;text-align:center;flex:none}
.unit{font-size:12px;color:var(--ink-3);flex:none}

@keyframes springIn{
 from{opacity:0;transform:translateY(8px) scale(.99)}
 to{opacity:1;transform:none}
}
@media(min-width:680px){
 .top-wrap{padding-top:14px}
 header{height:56px;border-radius:20px}
 #token{width:150px}
 main{padding:24px 16px 48px}
 .rules-grid{grid-template-columns:1fr 1fr;gap:14px}
}
@media(prefers-reduced-motion:reduce){
 *,*::before,*::after{animation:none !important;transition-duration:.01ms !important}
}
</style></head><body>
<div class="top-wrap">
<header>
 <p id="backRow"><a class="back-btn" href="/" aria-label="返回聊天" title="返回聊天">
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></svg>
 </a></p>
 <div class="head-title">
  <h1>规则与记忆</h1>
  <small id="mode">加载中</small>
 </div>
 <input id="token" type="password" placeholder="访问令牌">
</header>
</div>

<main>
 <div id="standaloneNotice" class="card" style="display:none"></div>

 <section>
  <h2>快速评估</h2>
  <div class="card">
   <textarea id="jd" rows="3" placeholder="粘贴岗位描述，例如：AI评测实习生 深圳南山 大模型评测与提示词优化 180元/天"></textarea>
   <div class="bar">
    <label class="toggle"><input type="checkbox" id="useLlm"><span>模型复核</span></label>
    <button class="btn-primary" id="go">评估岗位</button>
   </div>
   <div id="out"></div>
  </div>
 </section>

 <section>
  <h2>筛选规则</h2>
  <div class="card">
   <div class="rules-grid">
    <div><span class="field-label">对口关键词（每行一项）</span><textarea id="kw" rows="6"></textarea></div>
    <div><span class="field-label">硬拒清单（每行一项）</span><textarea id="rej" rows="6"></textarea></div>
   </div>
   <div class="bar">
    <small id="ruleMsg"></small>
    <button class="btn-primary" id="saveRules">保存规则</button>
   </div>
  </div>
 </section>

 <section>
  <h2>定时任务</h2>
  <div class="card">
   <div id="sched" class="list"></div>
   <div class="add-row">
    <input class="field" id="schedTask" placeholder="任务内容" style="flex:1">
    <input class="field" id="schedEvery" type="number" min="5" value="60">
    <span class="unit">分</span>
    <button class="ghost" id="addSched">添加</button>
   </div>
  </div>
 </section>

 <section>
  <h2>长期记忆</h2>
  <div class="card">
   <div id="mem" class="list"></div>
   <div class="add-row">
    <input class="field" id="newMem" placeholder="新增一条偏好或背景记忆" style="flex:1">
    <button class="ghost" id="addMem">添加</button>
   </div>
  </div>
 </section>

 <section>
  <h2>评估记录</h2>
  <div id="hist"></div>
 </section>
</main>

<script>
const $=id=>document.getElementById(id);
const esc=t=>String(t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tokEl=$('token');tokEl.value=localStorage.getItem('agentToken')||'';
tokEl.onchange=()=>{localStorage.setItem('agentToken',tokEl.value.trim());load().catch(e=>{$('mode').textContent='验证失败：'+e.message;});};
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',
 headers:{'Content-Type':'application/json','X-Agent-Token':localStorage.getItem('agentToken')||''},
 body:body?JSON.stringify(body):undefined});let j={};try{j=await r.json();}catch(e){}
 if(!r.ok){throw new Error(j.error||('HTTP '+r.status));}return j;}
const isMounted=location.pathname==='/rules';
if(!isMounted){$('backRow').style.display='none';$('standaloneNotice').style.display='block';
 $('standaloneNotice').textContent='当前为规则与记忆独立页；需聊天窗口、在线模型配置与后台定时任务执行请运行 python3 harness.py';}
async function load(){
 const s=await api('/api/state');
 const m=$('mode');
 m.textContent=s.hasKey?('模型已接入 · '+(s.model||'')):(isMounted?'离线关键词模式 · 可回聊天页配密钥':'离线关键词模式');
 m.dataset.state=s.hasKey?'ready':'offline';
 $('kw').value=s.keywords.join('\\n'); $('rej').value=s.hard_reject.join('\\n');
 $('sched').innerHTML=(s.schedules||[]).map(x=>`<div class="list-item"><div class="list-main">${esc(x.task)} <span class="list-meta">#${Number(x.id)} · 每${Number(x.every_min)}分 · ${x.enabled?'启用':'暂停'}</span></div>
  <button class="ghost" onclick="pauseSched(${Number(x.id)},${x.enabled?0:1})">${x.enabled?'暂停':'恢复'}</button>
  <button class="ghost danger" onclick="delSched(${Number(x.id)})">删除</button></div>`).join('')||'<div class="empty-note">暂无定时任务</div>';
 $('mem').innerHTML=s.memory.map(m=>`<div class="list-item"><div class="list-main">${esc(m.note)}</div>
  <button class="ghost danger" onclick="delMem(${Number(m.id)})">删除</button></div>`).join('')||'<div class="empty-note">暂无记忆</div>';
 $('hist').innerHTML=s.jobs.map(j=>`<div class="card"><div class="job-head"><span class="badge ${esc(j.verdict)}">${esc(j.verdict)}</span>
  <span class="list-meta">${esc(new Date(j.ts*1000).toLocaleString())}</span></div>
  <p class="job-text">${esc(j.text)}</p>
  <div class="job-meta">命中：${esc(j.hits.join('、'))||'无'} · 硬拒：${esc(j.rejects.join('、'))||'无'}</div>
  ${j.note?`<div class="job-note">${esc(j.note)}</div>`:''}
  <div class="job-foot"><button class="ghost danger" onclick="delJob(${Number(j.id)})">删除</button></div></div>`).join('')||'<div class="card"><div class="empty-note">暂无评估记录</div></div>';
}
async function delMem(id){try{await api('/api/memory/delete',{id});await load();}catch(e){alert(e.message);}}
async function delJob(id){try{await api('/api/jobs/delete',{id});await load();}catch(e){alert(e.message);}}
async function pauseSched(id,enabled){try{await api('/api/schedules/pause',{id,enabled});await load();}catch(e){alert(e.message);}}
async function delSched(id){try{await api('/api/schedules/delete',{id});await load();}catch(e){alert(e.message);}}
$('addSched').onclick=async()=>{try{await api('/api/schedules/add',{task:$('schedTask').value.trim(),every_min:Number($('schedEvery').value)});$('schedTask').value='';await load();}catch(e){alert(e.message);}};
$('go').onclick=async()=>{const text=$('jd').value.trim();if(!text)return;
 $('out').innerHTML='<div class="card"><div class="empty-note">评估中…</div></div>';
 try{const r=await api('/api/evaluate',{text,useLlm:$('useLlm').checked});
 $('out').innerHTML=`<div class="card"><div class="job-head"><span class="badge ${esc(r.verdict)}">${esc(r.verdict)}</span></div>
  <div class="job-meta">命中：${esc(r.hits.join('、'))||'无'} · 硬拒：${esc(r.rejects.join('、'))||'无'}</div>
  ${r.note?`<div class="job-note">${esc(r.note)}</div>`:''}</div>`;await load();}catch(e){$('out').innerHTML='<div class="card"><div class="empty-note">出错：'+esc(e.message)+'</div></div>';}};
$('saveRules').onclick=async()=>{try{await api('/api/rules',{
 keywords:$('kw').value.split('\\n').map(x=>x.trim()).filter(Boolean),
 hard_reject:$('rej').value.split('\\n').map(x=>x.trim()).filter(Boolean)});
 $('ruleMsg').textContent='已保存';await load();}catch(e){$('ruleMsg').textContent='保存失败：'+e.message;}};
$('addMem').onclick=async()=>{const note=$('newMem').value.trim();if(!note)return;
 try{await api('/api/memory/add',{note});$('newMem').value='';await load();}catch(e){alert(e.message);}};
load().catch(e=>{$('mode').textContent='加载失败：'+e.message;});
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
