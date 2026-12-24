#!/usr/bin/env python3
"""Web UI + editable SQLite database for job-screen-agent. Zero dependencies.

Run:  python3 app.py            -> http://127.0.0.1:8765
      python3 app.py --port 9000 --host 0.0.0.0

Everything a user can change lives in agent.db (SQLite): screening keywords,
hard-reject list, memory notes, and every evaluated job. Edit them in the
browser; no code or config files to touch. Without an LLM key the keyword
screening still works; with a key the agent loop gives a written verdict.
"""
import argparse, json, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import main as agent

DB = Path(__file__).parent / "agent.db"

def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    con.executescript("""
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, ts INTEGER, text TEXT,
        verdict TEXT, hits TEXT, rejects TEXT, note TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS memory(id INTEGER PRIMARY KEY, ts INTEGER, note TEXT);
    """)
    for key, default in (("keywords", agent.KEYWORDS), ("hard_reject", agent.HARD_REJECT)):
        con.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (key, json.dumps(default, ensure_ascii=False)))
    con.commit()
    return con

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
<h1>岗位筛选 Agent</h1><p><a href="/">← 回聊天窗口</a></p>
<p><small id="mode"></small></p>
<textarea id="jd" rows="4" placeholder="粘贴岗位描述，例如：AI评测实习生 深圳南山 大模型评测与提示词优化 180元/天"></textarea>
<p class="row"><button id="go">评估这个岗位</button>
<label><input type="checkbox" id="useLlm" style="width:auto"> 用模型给书面结论（需密钥）</label></p>
<div id="out"></div>

<h2>筛选规则（可编辑，保存即生效）</h2>
<div class="card"><b>对口关键词</b>（每行一个）<textarea id="kw" rows="6"></textarea>
<p><b>硬拒清单</b>（每行一个）</p><textarea id="rej" rows="4"></textarea>
<p><button class="ghost" id="saveRules">保存规则</button> <small id="ruleMsg"></small></p></div>

<h2>记忆（可编辑）</h2>
<div class="card"><div id="mem"></div>
<p class="row"><input id="newMem" placeholder="加一条记忆" style="flex:1">
<button class="ghost" id="addMem">添加</button></p></div>

<h2>评估历史</h2><div id="hist"></div>

<script>
const $=id=>document.getElementById(id);const esc=t=>String(t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',
 headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});return r.json();}
async function load(){
 const s=await api('/api/state');
 $('mode').textContent=s.hasKey?'模型已接入：可勾选书面结论':'未填密钥：关键词筛选可用，填 .env 后重启可启用模型结论';
 $('kw').value=s.keywords.join('\\n'); $('rej').value=s.hard_reject.join('\\n');
 $('mem').innerHTML=s.memory.map(m=>`<p class="row"><span style="flex:1">${esc(m.note)}</span>
  <button class="ghost" onclick="delMem(${m.id})">删</button></p>`).join('')||'<small>暂无记忆</small>';
 $('hist').innerHTML=s.jobs.map(j=>`<div class="card"><span class="${j.verdict}">${j.verdict}</span>
  <small>${new Date(j.ts*1000).toLocaleString()}</small><br>${esc(j.text)}
  <br><small>命中：${esc(j.hits.join('、'))||'无'}；硬拒：${esc(j.rejects.join('、'))||'无'}</small>
  ${j.note?`<br>${esc(j.note)}`:''}
  <p><button class="ghost" onclick="delJob(${j.id})">删除这条</button></p></div>`).join('')||'<small>暂无记录</small>';
}
async function delMem(id){await api('/api/memory/delete',{id});load();}
async function delJob(id){await api('/api/jobs/delete',{id});load();}
$('go').onclick=async()=>{const text=$('jd').value.trim();if(!text)return;
 $('out').innerHTML='<div class="card">评估中…</div>';
 const r=await api('/api/evaluate',{text,useLlm:$('useLlm').checked});
 $('out').innerHTML=`<div class="card"><span class="${r.verdict}">${r.verdict}</span>
  <br><small>命中：${esc(r.hits.join('、'))||'无'}；硬拒：${esc(r.rejects.join('、'))||'无'}</small>
  ${r.note?`<br>${esc(r.note)}`:''}</div>`;load();};
$('saveRules').onclick=async()=>{await api('/api/rules',{
 keywords:$('kw').value.split('\\n').map(x=>x.trim()).filter(Boolean),
 hard_reject:$('rej').value.split('\\n').map(x=>x.trim()).filter(Boolean)});
 $('ruleMsg').textContent='已保存';load();};
$('addMem').onclick=async()=>{const note=$('newMem').value.trim();if(!note)return;
 await api('/api/memory/add',{note});$('newMem').value='';load();};
load();
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if urlparse(self.path).path == "/api/state":
            con = db()
            self.send_json({
                "hasKey": bool(agent.KEY),
                "keywords": get_list(con, "keywords"),
                "hard_reject": get_list(con, "hard_reject"),
                "memory": [dict(r) for r in con.execute("SELECT * FROM memory ORDER BY id DESC LIMIT 50")],
                "jobs": [{**dict(r), "hits": json.loads(r["hits"]), "rejects": json.loads(r["rejects"])}
                         for r in con.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 50")],
            }); con.close()
        else:
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        origin = self.headers.get("Origin", "")
        if origin and urlparse(origin).netloc != self.headers.get("Host", ""):
            self.send_json({"error": "cross-origin rejected"}); return
        _d = getattr(self, "_data", None)
        import hmac as _hmac
        _tok = __import__("os").environ.get("AGENT_TOKEN", "")
        if _tok and not _hmac.compare_digest(self.headers.get("X-Agent-Token", ""), _tok):
            self.send_response(401); self.end_headers(); self.wfile.write(b'{"error":"unauthorized"}'); return
        try:
            _len = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_response(400); self.end_headers(); return
        if _len < 0 or _len > 200000:
            self.send_response(413); self.end_headers(); return
        try:
            data = _d if _d is not None else json.loads(self.rfile.read(_len) or b"{}")
        except Exception:
            self.send_response(400); self.end_headers(); return
        path = urlparse(self.path).path
        con = db()
        if path == "/api/evaluate":
            text = data.get("text", "").strip()
            verdict, hits, rejects = screen(con, text)
            note = ""
            if data.get("useLlm") and agent.KEY:
                try:
                    sem = agent.evaluate_job_semantic(text)
                    if sem.get("verdict") in ("PASS", "SKIP", "REJECT"):
                        verdict = sem["verdict"]
                    note = json.dumps(sem, ensure_ascii=False)
                except Exception as e:
                    note = f"模型调用失败（{e}），以上为关键词判定。"
            con.execute("INSERT INTO jobs(ts,text,verdict,hits,rejects,note) VALUES(?,?,?,?,?,?)",
                        (int(time.time()), text, verdict, json.dumps(hits, ensure_ascii=False),
                         json.dumps(rejects, ensure_ascii=False), note))
            con.commit()
            self.send_json({"verdict": verdict, "hits": hits, "rejects": rejects, "note": note})
        elif path == "/api/rules":
            for key in ("keywords", "hard_reject"):
                con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",
                            (key, json.dumps(data.get(key, []), ensure_ascii=False)))
            con.commit(); self.send_json({"ok": True})
        elif path == "/api/memory/add":
            agent.remember(data.get("note", ""))
            self.send_json({"ok": True})
        elif path == "/api/memory/delete":
            agent.delete_memory(data.get("id")); self.send_json({"ok": True})
        elif path == "/api/jobs/delete":
            con.execute("DELETE FROM jobs WHERE id=?", (data.get("id"),)); con.commit(); self.send_json({"ok": True})
        else:
            self.send_json({"error": "unknown path"})
        con.close()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    db().close()
    print(f"岗位筛选 Agent 已启动：http://{args.host}:{args.port}  (Ctrl+C 停止)")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
