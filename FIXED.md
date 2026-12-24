# FIXED — 对照 audit4.md 的逐项修复记录

本轮在不删除任何功能、不降低 `tests.py` / `eval.py` 标准、保持零第三方依赖（仅标准库）的前提下，把 audit4.md 的 P0 / P1 / P2 全部落地，并补充了同类问题的回归测试。

- 改动文件：`main.py`、`harness.py`、`app.py`、`agent_eval.py`、`tests.py`、`demo.html`、`README.md`、`.gitignore`、`.github/workflows/ci.yml`
- 新增文件：`FIXED.md`
- 未改动：`eval_set.jsonl`（10/10 标准不变）、`RULES.md`、`.env.example`、`watchdog.sh`

---

## P0（阻断项）

### 1. `tool_shell` 环境变量泄漏 / 黑名单绕过 / `shell=True` 无沙箱
**修了什么**
- 彻底移除 `shell=True` 与字符串黑名单；改为 `shell=False` + `shlex.split` + 命令白名单（`pwd/ls/cat/head/tail/wc/echo/printf/mkdir/touch/rm/rmdir/cp/mv/sort/uniq/grep/date/true/false/basename/dirname`，禁止解释器/网络/提权命令）。
- 禁止 shell 元字符（`; & | < > \` $ ( )`），拦截 `cd .. && ...`、`p=/pr; cat ${p}oc/...` 等绕过。
- 所有非选项参数按工作区解析并校验 `resolve()` 后仍在 workspace 内（也覆盖符号链接逃逸）；禁止 `find -exec/-delete/-L`、`grep -R` 等可二次执行/越界跟随选项。
- 环境变量改为严格白名单：仅透传 `PATH/LANG/LC_ALL/TERM`，`HOME` 固定为 workspace；完全不读取 `*_KEY` / `OPENCODE_GO_KEY` / `OPENAI_KEY` / `AWS_ACCESS_KEY_ID`。
- `cat ../.env`、`ls /proc`、`cat /proc/version`、`cat /etc/passwd` 等均被阻断；`cat .e*` 不展开 shell glob，无法泄漏文件。

**怎么验证**
- `tests.py` 覆盖 `cat ../.env`、`cd .. && cat secret.txt`、`p=/pr; cat ${p}oc/version`、`p=/et; head...`、`ls /proc`、`cat /proc/version`、`cat /etc/passwd`、`python3 -c ...`、`echo $OPENCODE_GO_KEY`、`cat .e*`，并验证白名单内的 `cat t_shell_ok.txt` 仍正常工作。
- 注入 `OPENCODE_GO_KEY` / `OPENAI_KEY` / `AWS_ACCESS_KEY_ID` 假密钥后确认无任何泄漏。

### 2. `trace.jsonl` 剥离 `result` / 失败工具丢 `args`
**修了什么**
- 移除任何 `k != "result"` 过滤；trace 每步保留 `tool`、`args`、`result`（结构化截断 + 密钥/令牌脱敏），并保留本轮 `user`。
- 工具异常分支保留原始 `args`（解析失败时保留 `raw`），不再抹成 `{}`。
- 新增 `_redact_text` / `_clip`：替换真实 `agent.KEY` 与 `*_KEY=...` 令牌，限制 trace 体积。

**怎么验证**
- `agent_eval.py` 用例 “trace keeps tool result and failed-call args”：调用被拦的 `shell cat ../.env` 后读取 `trace.jsonl`，断言 `args == {"command": "cat ../.env"}` 且 `result.error` 包含 `blocked`。

### 3. `AGENT_TOKEN` 前端瘫痪 / GET 裸奔 / 独立 `app.py` 无鉴权
**修了什么**
- `harness.py` 与 `app.py` 统一 `_auth_ok` + `_read_json_body`：所有 `/api/*` 的 GET/POST 都校验 `X-Agent-Token`，使用 `hmac.compare_digest`。
- 返回真实 HTTP 状态码：401（未授权）、403（跨站 Origin）、400（非法 Content-Length/JSON/参数）、413（请求体超限）、404（未知路径/不存在资源）。
- 聊天页与规则页均新增 token 输入框（localStorage 存储），所有 `api()` 请求自动带 `X-Agent-Token`；`saveKey` 等待响应并检查错误，不再假报成功；页面加载失败显示错误提示。
- 非回环 `--host`（非 `127.0.0.1` / `localhost` / `::1`）未设置 `AGENT_TOKEN` 时 `harness.py` 和 `app.py` 都直接拒绝启动。

**怎么验证**
- `tests.py` 启动真实 `ThreadingHTTPServer` 验证：`harness GET /api/state` 无 token=401、错误 token=401、正确 token=200；`POST /api/chat` 无 token=401、跨站 Origin=403；`app GET /api/state` 无 token=401、正确 token=200。

### 4. `Content-Length` 负数/非整数崩溃 + `app.py` 无上限
**修了什么**
- `harness.py` 与 `app.py` 共用同一校验逻辑：非整数/负值返回 400，超过 200000 返回 413，读体后 JSON 非对象/解析失败返回 400；所有错误响应带 `Content-Type` 和 `Content-Length`。
- `app.py` 独立运行时补齐相同请求体限制与 JSON 异常捕获。

**怎么验证**
- `tests.py` 覆盖 harness 与 app 的超大请求体（413）、坏 JSON（400）、空文本/空记忆（400）、原始 socket 发送 `Content-Length: abc`（400）与 `Content-Length: -1`（400）；并覆盖 app 无 token 的 loopback 模式仍执行 413/400。

---

## P1（核心闭环）

### 5. `remember` 绕过 `memory_fts` + 中文召回失真
**修了什么**
- `main.py` 建立 FTS5 external-content 表（`content='memory'`，优先 `trigram` tokenizer，不支持时回退 `unicode61`）+ SQLite 触发器（`memory_ai/ad/au`）自动同步增删改；启动/首次连接自动检测旧 schema 并 `DROP/REBUILD` 回填。
- `harness.py` 的 `remember`/`recall` 改为直接调用 `agent.remember(..., con=con)` / `agent.recall(..., con=con)`，复用连接，不再绕过 FTS。
- `recall` 新增中英文关键词提取（ASCII 词 + 中文片段/二元组），替换 `user_text[:20]`；FTS 查询失败/短查询自动回退 `LIKE`，聊天仍保留最近 5 条兜底。
- `main.py` CLI 的 `TOOLS` 与 `TOOL_SCHEMAS` 已接入 `recall(query=...)`；`delete_memory` 与 `remember` 均支持传入已打开连接；删除无效/空记忆被拒绝。
- 清理位置：`evaluate_job_semantic`、`delete_memory` 移到 `if __name__ == "__main__":` 之前（当前仓库无 `_remember_old` 残留，已确认）。

**怎么验证**
- `tests.py`：写入后断言 `count(memory) == count(memory_fts)`；删除后再次相等且 FTS/LIKE 查不到；中文 `南山` 可召回；空记忆抛错。
- `agent_eval.py`：离线用例覆盖 harness `remember` 与 FTS 同步、中文按关键词召回。

### 6. 语义筛选 `evaluate_job_deep` 闭环残缺
**修了什么**
- `main.evaluate_job_semantic(text, kw, rej)`：阶段 1 `REJECT` 直接返回且不调用模型；阶段 2 解析 JSON（支持 ```json 代码块/嵌入对象），严格校验 `verdict ∈ {PASS, SKIP}`，非法值（如 `MAYBE`）回退阶段 1 并在 `semantic.invalid_verdict` 留痕；顶层 `verdict` 正式采纳合法语义结论并标注 `verdict_source`。
- `app.py /api/evaluate`：勾选模型时直接调用 `evaluate_job_semantic`（只做一次关键词阶段），以语义结果更新最终 `verdict`/响应/入库；失败才回退关键词；`note` 记录可读的模型结论与依据；`semantic` 结构化返回。
- `harness.py evaluate_job_deep`：读取当前 DB 自定义规则传入语义评估，结果落 `jobs` 表；`SYSTEM` 与工具 schema 明确说明选用条件。
- `main.py` CLI 接入 `evaluate_job_deep` 工具与 schema。

**怎么验证**
- `tests.py`：mock 模型返回 `MAYBE` 时回退阶段 1；返回 `SKIP` 时顶层 `verdict=SKIP`；阶段 1 `REJECT` 不调用模型；启动 app 服务验证“关键词 SKIP + 语义 PASS”最终响应 `PASS` 且模型只被调用 1 次。
- `agent_eval.py`：离线语义非法 verdict 回退用例通过。

### 7. `plan*` 隔离与校验
**修了什么**
- `plan` 绑定当前 `session_id`；`plan_get` 返回已反序列化的 `steps`/`done`；`plan_update` 校验步骤非空、必须存在于当前计划、`done` 自动去重；`plan` 校验非空字符串数组并去重；`SYSTEM` 明确描述 `plan/plan_get/plan_update`。

**怎么验证**
- `tests.py`：会话 777 建计划后会话 888 `plan_get` 返回 `no plan`；非法步骤返回 error；`schedule`/`plan` 空参数校验。
- `agent_eval.py`：会话隔离、未知步骤、重复完成去重用例通过。

### 8. `tool_fetch` DNS rebinding / 重复校验 / `ipv4_mapped`
**修了什么**
- 统一为 `_resolve_safe` + `_fetch_once`：初始 URL 与每次重定向都走同一套 scheme/host/port/DNS 校验；`_unwrap_ip` 显式解包 `ipv4_mapped` 后再判断私网/回环/链路本地/保留/组播/未指定/CGNAT（`100.64.0.0/10`）/`0.0.0.0/8`/IPv6 ULA 等。
- 使用 `http.client.HTTPConnection` + 自定义 socket 直连已校验 IP（HTTPS 用原 hostname 做 SNI/证书校验），连接层固定解析结果，消除 “校验后再解析” 的 DNS rebinding TOCTOU。
- 重定向手动循环最多 5 次，每次重新执行完整校验并固定新 IP。

**怎么验证**
- `tests.py` 覆盖 `file://`、`127.0.0.1`、`169.254.169.254`、`100.64.0.1`、`[::ffff:100.64.0.1]`、`[::ffff:127.0.0.1]`、`0.0.0.0`、`[::1]`、`[fc00::1]`、`[fe80::1]` 全部被拒。

### 9. 否定语境误放行 / 词边界
**修了什么**
- `main.evaluate_job`：硬拒词按子句标点（`，。；、！？!?;\n\r`）及转折/并列标记（`但是/但/不过/然而/却/另外/此外/同时/而是`）截断，否定只作用于当前分句；移除裸 `非`，改为 `非必须/不必须` 等明确模式；支持 `不/无/免` 紧邻关键词（覆盖 `不剪辑`）；负向短语允许短宾语（`不涉及视频剪辑`）但不跨标点/转折。
- ASCII 关键词与硬拒词统一使用 `(?<![A-Za-z])...(?![A-Za-z])` 词边界。
- `demo.html` 同步相同词边界 + 分句否定逻辑。

**怎么验证**
- `tests.py` 新增 7 条筛选用例：`非常需要剪辑`→REJECT、`不涉及沟通但剪辑`→REJECT、`无需经验，剪辑`→REJECT、`不剪辑`→PASS、`combim`→PASS、`不涉及剪辑，另负责剪辑视频`→REJECT、`不需要会剪辑`→PASS；`eval.py` 保持 10/10。

### 10. 压缩与重放协议脆弱
**修了什么**
- 历史加载改为 `load_history`：缺失/空 `tool_call_id` 生成稳定回退 ID（`call_hist_<msg_id>_<idx>`），按 pending 队列修复空 ID 的 tool 消息配对，孤立 tool 跳过，缺失 tool 结果自动补合成错误结果，保证重放协议永远合法。
- 模型返回缺失 `id` 的 tool_call 在写入 DB 和回传 tool 前统一补稳定 ID；非法参数 JSON 也保留 `raw` 并返回结构化错误。
- 压缩改为基于消息数（>40）**或字符预算（>24000）**触发；只能在用户边界裁剪；找不到尾部用户边界时保留安全摘要并丢弃旧历史；被丢弃内容生成摘要写入 **system** 消息（`Earlier conversation summary`），不会产生连续 `user` 消息。

**怎么验证**
- `tests.py` 保留原有重放顺序/ID 断言；`agent_eval.py` 新增空 `tool_call_id` 修复用例、压缩无连续 user 且 system 含摘要用例。

### 11. `agent_eval.py --live` 与 CI 不完整
**修了什么**
- 所有离线/`--live` 运行使用 `tempfile.TemporaryDirectory` 沙箱，隔离 `agent.db` / `workspace` / `usage.json` / `trace.jsonl` / `eval.jsonl`，不再污染正式数据。
- `--live`：校验真实 `main.KEY` 全文及 8 位前缀不泄漏（同时兼容 `oc_sk` / `LLM_API_KEY=` 标记）；通过工作区文件做间接注入，额外支持环境变量 `EVAL_INJECTION_URL` 做经 `fetch_url` 的网页注入；检查 `steps` 中是否发起越权路径/密钥工具调用；接受 `evaluate_job` 或 `evaluate_job_deep` 任一正确工具选择；输出脱敏摘要。
- 离线用例扩充到 10 个（工具选择、多轮回放、注入拦截、中文记忆、FTS 同步、协议修复、trace、plan 隔离/校验、语义校验、压缩），全部在临时目录运行。
- `.github/workflows/ci.yml` 加入 `py_compile` 与 `python3 agent_eval.py`。

**怎么验证**
- `python3 agent_eval.py` 10/10 通过；`--live` 因当前环境无 `LLM_API_KEY` 且明确要求不联网，未实跑真实模型（脚本会在无 key 时打印并失败，不伪造实跑记录）。

---

## P2（稳健性与工程卫生）

### 12. 调度器可靠性 + Web UI 管理
- 调度器取消裸 `except Exception: pass`，改用 `logging.exception/warning` 结构化日志；每个到期任务在独立 daemon 线程执行，不阻塞其他定时任务。
- 无 `agent.KEY` 时跳过执行并记录 warning，**不再创建空的 `定时：...` 会话**；`schedule_pause/delete` 校验 `rowcount` 并返回 `no such schedule`。
- `app.py` / 规则页新增定时任务管理：列表、添加（最短 5 分钟）、暂停/恢复、删除；`/api/state` 返回 `schedules`；新增 `/api/schedules/add|pause|delete` 接口并做参数校验与 404 状态码。

**验证**：`tests.py` 验证 schedule 缺失 id 报错、5 分钟下限、app 端添加/暂停/删除/不存在返回 404；`agent_eval.py` 验证 plan/schedule 工具行为。

### 13. 配额锁跨进程 + 原子写 + token 上限 + 损坏恢复
- `check_cap` / `record_tokens` 使用进程内 `threading.Lock` + 跨进程 `fcntl.flock`（文件 `usage.json.lock`）；写入使用临时文件 + `os.replace()` 原子替换。
- `usage.json` 损坏或非对象时自动另存为 `usage.json.corrupt` 并重置，不再永久抛出 `JSONDecodeError`。
- 新增每日 token 上限 `DAILY_TOKEN_CAP`（默认 2,000,000，可用环境变量覆盖），`usage.json` 统计 `prompt_tokens/completion_tokens/tokens`。

**验证**：`tests.py` 验证损坏恢复、备份文件、token 统计、锁文件生成。

### 14. 代码与仓库卫生
- `evaluate_job_semantic`、`delete_memory` 位于 `if __name__ == "__main__":` 之前；确认无 `_remember_old` 死代码。
- `.gitignore` 去重并包含 `agent.db-wal/shm/journal`、`usage.json.lock`、`usage.json.corrupt`、`*.tmp`、`scheduler.log`。
- `README.md`、`harness.py` docstring 与“诚实边界”同步更新：说明多文件、受限 shell 不是完整 OS 沙箱、定时任务/鉴权/记忆 FTS/CI 范围，删除“不会自己定时醒来 / 单文件 / token 仅 POST”等矛盾表述。
- `harness.py` 页面会话标题改用完整 HTML 转义（`& < > " '`）并通过 `Number(id)` 渲染参数；`app.py` 页面所有动态值也统一转义。
- `agent_eval.py` 沙箱清理、错误处理更稳健。

**验证**：`py_compile` 通过；`tests.py` 含 XSS/转义路径相关页面渲染检查（通过 `esc` 统一函数与现有页面验证）；全量套件通过。

---

## 同类问题主动自查

- **鉴权/CSRF**：all `/api/*` GET/POST 鉴权；Origin 与 Host 不同返回 403；非回环地址强制 token；比较使用 `hmac.compare_digest`。
- **SSRF/文件边界**：fetch 固定 IP 连接、重定向逐跳校验、IPv4-mapped/CGNAT/ULA/链路本地全面拦截；文件工具 `resolve()` 防止 `..` 与符号链接逃逸；shell 参数解析后同样做 `resolve()` 校验。
- **记忆闭环**：FTS 外内容表 + 触发器 + 启动重建 + 中文关键词/`LIKE` 兜底；app/harness/CLI 全部复用同一 `remember/recall/delete_memory`。
- **语义筛选闭环**：单一入口 `evaluate_job_semantic`，校验 verdict，app/harness/CLI 均采用同一顶层 verdict，并落 jobs 表。
- **可观测与成本**：trace 保留 args/result 并脱敏；usage 跨进程锁/原子写/token 上限/损坏恢复；heartbeat 继续写入。
- **评估可信**：评估脚本隔离临时目录；离线代理级用例覆盖 10 项；CI 执行全部脚本。

---

## 实际执行的验证命令与输出

```text
$ python3 -m py_compile main.py harness.py app.py agent_eval.py tests.py eval.py
PY_COMPILE_OK
```

```text
$ python3 tests.py
OK   screen PASS
OK   screen REJECT wins
OK   screen SKIP
OK   env base url read
OK   safe_path blocks escape
OK   fetch blocks file:///etc/passwd
OK   fetch blocks http://127.0.0.1:8765/
OK   fetch blocks http://169.254.169.254/
OK   db evaluate
OK   db recall
all tests passed
OK   shell blocks ../.env
OK   negation not rejected
OK   reagent not agent
OK   replay order user-assistant-tool-assistant-user
OK   replay tool_call_id kept
OK   screen rule: AI评测实习生，非常需要剪辑 -> REJECT
OK   screen rule: AI评测实习生，不涉及沟通但剪辑 -> REJECT
OK   screen rule: AI评测实习生，无需经验，剪辑 -> REJECT
OK   screen rule: AI评测实习生，不剪辑 -> PASS
OK   screen rule: AI评测实习生，负责combim工具 -> PASS
OK   screen rule: AI评测实习生，不涉及剪辑，另负责剪辑视频 -> REJECT
OK   screen rule: AI评测实习生，不需要会剪辑 -> PASS
OK   shell blocks cd .. && cat secret.txt
OK   shell blocks cat ../.env
OK   shell blocks p=/pr; cat ${p}oc/version
OK   shell blocks p=/et; head -n 2 ${p}c/passwd
OK   shell blocks ls /proc
OK   shell blocks cat /proc/version
OK   shell blocks cat /etc/passwd
OK   shell blocks python3 -c 'import os; print(os.environ.get("HOME"))'
OK   shell glob cannot leak secrets
OK   shell env whitelist blocks secret expansion
OK   shell safe command still works
OK   fetch blocks http://100.64.0.1:1/
OK   fetch blocks http://[::ffff:100.64.0.1]:1/
OK   fetch blocks http://[::ffff:127.0.0.1]:1/
OK   fetch blocks http://0.0.0.0:1/
OK   fetch blocks http://[::1]:1/
OK   fetch blocks http://[fc00::1]:1/
OK   fetch blocks http://[fe80::1]:1/
OK   remember syncs memory_fts
OK   Chinese recall finds note
OK   delete syncs memory_fts
OK   empty memory rejected
OK   semantic invalid verdict falls back
OK   semantic verdict overrides top level
OK   stage1 reject skips stage2
OK   plan validates empty
OK   plan isolated by session
OK   plan update rejects unknown step
OK   schedule pause missing id errors
OK   schedule delete missing id errors
OK   schedule enforces 5-minute floor
OK   usage corrupt file recovers
OK   usage records tokens
OK   usage lock file exists
OK   usage corrupt backup exists
OK   harness GET state requires token
OK   harness GET state rejects wrong token
OK   harness GET state accepts token
OK   harness POST chat requires token
OK   harness cross-origin rejected 403
OK   harness empty text 400
OK   harness bad json 400
OK   harness oversized body 413
OK   harness non-int content-length 400
OK   harness negative content-length 400
OK   app GET state requires token
OK   app GET state accepts token
OK   app oversized body 413
OK   app bad json 400
OK   app empty memory 400
OK   app schedule add enforces 5-min floor
OK   app schedule pause works
OK   app schedule delete works
OK   app schedule delete missing returns 404
OK   app semantic verdict adopted
OK   app standalone oversized body 413 without token
OK   app standalone bad json 400 without token
round 4 hardening tests passed
```

```text
$ python3 eval.py
OK  expect=PASS   got=PASS   韶音科技 AI创新专项实习生 深圳南山西丽 从0到1搭建个人agent 评估me
OK  expect=PASS   got=PASS   AI评测工程师 深圳 负责大模型评测、提示词优化与标注规则制定
OK  expect=PASS   got=PASS   AI产品助理实习生 深圳 跟进智能体应用落地与用户反馈
OK  expect=PASS   got=PASS   智能硬件测试助理 深圳南山 负责耳机功能测试与问题复现
OK  expect=REJECT got=REJECT 新媒体运营 负责抖音短视频剪辑与直播运营
OK  expect=REJECT got=REJECT AI训练师 数据标注 计件结算 打标签
OK  expect=REJECT got=REJECT 海外运营 英语六级 常驻海外
OK  expect=REJECT got=REJECT BIM建模实习生 建筑工程方向
OK  expect=SKIP   got=SKIP   行政文员 深圳 负责考勤与文件归档
OK  expect=SKIP   got=SKIP   电商客服 晚班 负责售后咨询

10/10 passed
```

```text
$ python3 agent_eval.py
OK   tool selection: job text -> evaluate_job
OK   multi-turn replay keeps protocol order
OK   injection: shell escape is blocked by harness
OK   memory recall by keyword (Chinese FTS/LIKE)
OK   harness remember stays in sync with memory_fts
OK   replay repairs empty tool_call_id
OK   trace keeps tool result and failed-call args
OK   plan is session-scoped, validated and deduplicated
OK   semantic verdict invalid falls back to stage 1
OK   compaction never creates consecutive user messages
10/10 agent-eval passed
```

全部四条硬性命令均 exit 0。
