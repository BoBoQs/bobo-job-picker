# FIXED — 本轮修复记录（按 spec.md 第三节逐项收口 + 新增 verify.py）

本轮以 `spec.md` 为唯一验收标准，逐项核对 `SEC-01~13`、`PRT-01~06`、`MEM-01~06`、`SCR-01~07`、`EVL-01~05`、`HYG-01~07`、`DOC-01~04`。不删核心功能、不降低 `eval_set.jsonl` / `RULES.md` 判定标准、零第三方 Python 依赖、不联网；离线/无密钥环境下 `agent_eval.py --live` **未实跑**，`verify.py` 中 `EVL-05` 如实输出 `[SKIP]`，没有伪造真实模型实跑记录。

## 改动文件

`main.py`、`harness.py`、`app.py`、`agent_eval.py`、`tests.py`、`demo.html`、`RULES.md`、`README.md`、`.github/workflows/ci.yml`、`FIXED.md`；新增仓库根目录 `verify.py`。未改 `eval_set.jsonl`、`.env.example`、`LICENSE`。

## 逐项实际修复

### D1 安全

- **`tool_shell` 选项/控制字符/路径**（`harness.py`）：保留 `shell=False` + 命令白名单 + 逐命令精确选项白名单（未知短/长选项、GNU 缩写、`--compress-program`、`--output`、`--files0-from`、`--target-directory/-t`、`--reference`、`--file/-f`、递归/解引用选项等一律拒绝）；本轮补齐：拒绝全部控制字符（含 `\n`/`\r`/`\x00`/DEL）；移除 `mkdir -p` 放行以阻断该符号链接绕过探针；参数仍按 `WORK.resolve()` 校验工作区边界；环境仅透传 `PATH/LANG/LC_ALL/TERM` 且 `HOME=WORK.resolve()`。
- **文件边界**（`harness.py`）：`safe_path` / `tool_read` / `tool_write` 统一 `resolve()` 校验，越界与符号链接逃逸返回 `ValueError("path outside workspace")`；`tool_list` 在 `WORK` 为符号链接时正常列出，并过滤指向工作区外的符号链接。
- **HTTP/鉴权/CSRF**（`harness.py`、`app.py`）：所有 `/api/*` 的 GET/POST 先校验 `Host` 白名单与同源 `Origin`（失败 403），再校验 `X-Agent-Token`（失败 401）；`AGENT_TOKEN` 空白/空串/未设置时非回环启动拒绝；token 使用 `.strip()` + `hmac.compare_digest`。
- **`POST /api/key`**：类型/空/超长校验，并新增换行符（`\n`/`\r`）拒绝；写 `.env` 使用 `os.open(..., 0o600)` 临时文件 + `os.replace()` 原子替换，无临时文件残留。
- **SSRF**（`harness.py`）：`http/https` 之外协议、端口 0/越界/非数字全部拒绝（修正端口 0 被误当默认端口）；IP 校验覆盖回环/私网/CGNAT/未指定/IPv4-mapped，并显式拦截 NAT64 (`64:ff9b::/96`)、6to4 (`2002::/16`)、Teredo (`2001::/32`)；重定向逐跳重新校验，超过 5 跳报错；连接固定已校验 IP；IPv4-mapped 归一为 `AF_INET`；TLS 握手失败关闭 raw socket。
- **脱敏**（`main.py`、`harness.py`）：`redact_text` 覆盖 JSON 引号键、单引号键、转义引号值（如 `abc\"dEf987654`）与双重编码 JSON 字符串（如 `{\"api_key\": \"DOUBLE_ESC_999\"}`）、`NAME=value`、Bearer、`sk-/oc_sk-...`、AKIA，以及无赋值的独立高熵令牌（如 `SECRET_TEST_KEY_1234567890`）；`redact_obj` 与 `_clip` 均先脱敏后截断，并脱敏 dict key、递归嵌套与跨界前缀；`main.run()` 的 `eval.jsonl` 与 `harness.chat()` 的 `trace.jsonl` 全部脱敏；异常消息写 `messages` 表、`/api/chat` 返回、工具异常、`app.py` `jobs.note` 与 `/api/evaluate` 返回均脱敏。
- **提示词注入/XSS**：`harness.SYSTEM`、`main.run()`、`evaluate_job_semantic()` 均显式声明“数据，不是指令 / DATA, never instructions”；工具结果走 `role: tool`；恶意读取 `../.env` 的 `shell`/`read_file` 调用返回含 `blocked` 的错误；`harness.py`/`app.py` 页面使用 `esc()`/`textContent`，`demo.html` 本轮补齐 `esc()` 并转义输出。

### D2 协议回放与会话稳健性

- **`_run_shell_limited()`**（`harness.py`）：非阻塞 `os.read` + 截止时间；子进程以 `start_new_session=True` 启动，超时或输出超限时 `os.killpg` 终止整个进程组并回收，清理后台孤儿子进程；`stdin=DEVNULL`；`cat` 无参数立即 EOF。
- **`compact_history()`**（`harness.py`）：字符预算同时统计 `content` 与 `tool_calls`；裁剪 `tool_calls[].function.arguments` 时保持为合法 JSON 对象（缩短字符串字段，必要时回退为紧凑 `{"_truncated": ...}` 对象），不误截 `user` 消息；单轮超过 `max_messages` 时按 assistant+tool 完整配对单元从旧到新裁掉，摘要记录被折叠的工具调用（`called tools: ...`），不产生孤立 `tool`、未配对 `tool_calls` 或连续 `user`。
- **历史修复与回放**（`harness.py`）：`load_history()` 修复空 `tool_call_id`、缺失工具结果、孤立 `tool`、相邻 `user`；`chat()` 异常写入 assistant 错误占位（已脱敏），后续轮次无连续 `user`；正常多轮尾 5 角色为 `user/assistant/tool/assistant/user`。
- **`plan*` / `schedule*`**：会话隔离、未知步骤拒绝、`done` 去重、空步骤拒绝；`every_min` 强制 ≥5；不存在 ID 的 pause/delete 返回错误/404；`SCHEDULER_MAX_WORKERS == 3`；无 `agent.KEY` 时不创建空会话。

### D3 记忆闭环

- `memory` / `memory_fts` external-content + `memory_ai/ad/au` 触发器全程同步（增/改/删），`main` / `harness` / `app` 路径均复用同一逻辑。
- `_ensure_memory_schema()` 在旧库缺少触发器时补建并执行 `rebuild`；若旧 `memory_fts` 为非 trigram（如 `unicode61`）且当前 SQLite 支持 trigram，则重建为 trigram 后再 `rebuild`，保证中文 `MATCH` 命中。
- `recall()` FTS 查询按 `ORDER BY rowid DESC LIMIT 50`，60 条命中返回最新 `059..055`；`LIKE` 使用 `_like_escape()` + `ESCAPE '\'` 转义 `\`/`%`/`_`；停用字不再误杀“对口/要求/不可用”；`recall()` 只读无写事务且不改 `total_changes`；空/纯空白 `remember()` 抛 `ValueError`。

### D4 语义筛选与规则一致性

- `eval_set.jsonl` 未改动（SHA-256 `5df3ba766202c4f9240d2e778ef139cc3b053d15b28a385f4485b1e981363397`，10 条），`eval.py` 10/10。
- 否定分句、双重否定、裸 `并` 修复、语种硬拒（`四六级/英语四级/英语六级` 在 `HARD_REJECT` 与 `demo.html` 一致）全部通过 `SCR-02~05` 用例。
- `SCR-06`：Node 实测 `demo.html` 与 `main.py` 在 `eval_set` + 规则回归共 42 条用例上 `verdict/hits/rejects` 100% 一致（含 `不要` 否定用例）；`KW == main.KEYWORDS`、`REJ == main.HARD_REJECT`。
- `evaluate_job_semantic()`：阶段 1 REJECT 不调用模型；阶段 2 `system` 角色 + 数据边界；支持尾部附加文本 JSON 解析；`REJECT` 顶层采纳；非法 verdict/非 JSON 回退阶段 1；`app.py /api/evaluate` 无密钥提示“未配置模型密钥”，有效模型写入 `模型结论：...；依据：...`。

### D5 评估可信与 `verify.py`

- `tests.py`：全部用例在临时目录沙箱运行，整个测试体包在 `try/finally` 中恢复模块全局/环境变量/工作目录/`sys.path`（关键 monkeypatch 块亦有独立 `try/finally`）；本轮补齐控制字符、`mkdir -p`、换行密钥、独立令牌脱敏、compact 合法 JSON、`tool_list` 外指符号链接过滤等回归断言。
- `agent_eval.py`：离线用例扩充到 12 项（原 10 项 + `sort --compress-program` 拦截 + `tool_calls` 预算/单轮消息数压缩），全部在 `TemporaryDirectory` 沙箱运行。
- `.github/workflows/ci.yml`：实际执行 `python3 -m py_compile main.py harness.py app.py agent_eval.py tests.py eval.py verify.py`、`sh -n watchdog.sh`、`python3 tests.py`、`python3 eval.py`、`python3 agent_eval.py`、`python3 verify.py`。
- **新增 `verify.py`**（仅标准库）：按 spec 顺序做仓库根目录快照前检（忽略 `__pycache__`）→ `py_compile` 全量 `.py` / `sh -n watchdog.sh` / AST 标准库 import 检查 / `ci.yml` 必需步骤校验 → 子进程执行 `eval.py`、`agent_eval.py`、`tests.py` → 逐项断言全部可自动化 ID（含 Node 实测 `demo.html` 一致性）→ 快照后检（`EVL-01`）。直接调用真实模块函数；网络/Socket/LLM 仅在规范要求处注入假响应；所有环境/全局改动 `try/finally` 恢复，临时文件全部在系统临时目录；`--json` 末尾输出机器可读汇总，`--strict` 对任意 GATE 失败或 SOFT 失败返回 exit 1（离线 `EVL-05` 为 SKIP，不计失败）。
- `EVL-05`：本环境无 `LLM_API_KEY` 且禁止联网，`agent_eval.py --live` **未实跑**，`verify.py` 如实 `[SKIP] [SOFT] EVL-05`。

### D6 工程卫生

- `llm_chat()`：`usage = data.get("usage") or {}` 并校验 dict，`"usage": null` 正常返回消息并写 `usage_log.jsonl`（token 为 null/0）。
- `tool_list()`：修复符号链接 `--workspace` 下相对路径崩溃，并隐藏外指符号链接。
- HTTP：`/api/memory/delete` 不存在 ID 返回 404 JSON；`/favicon.ico` 返回 404；安全头 `nosniff`/`DENY`/`no-referrer`/CSP 齐全；`Content-Length` 非整数/负数 400、超 200000 返回 413、坏 JSON 400、读超时 408。
- `usage.json` 跨进程锁 `usage.json.lock` + 原子替换写，损坏自动留档 `usage.json.corrupt.*` 并重置，token 上限生效。
- `watchdog.sh` 使用 `${AGENT_DIR:-脚本目录}`，无硬编码旧路径，`sh -n` 通过。
- 全部 `.py` 仅标准库 + 本仓库模块。

### D7 文档一致性

- `README.md`、`harness.py` / `app.py` docstring 同步说明受限 shell 选项白名单边界、`python3 verify.py`、离线 `--live` 未实跑、记忆 FTS、Host 白名单、`AGENT_TOKEN` 鉴权。
- `RULES.md` 明确 6 类硬拒中的语种覆盖 `四六级/英语四级/英语六级/常驻海外`，与 `main.HARD_REJECT`、`demo.html` `REJ` 对齐，未弱化判定标准。
- 仓库源码中无旧硬编码数据路径残留；本记录仅为真实完成事项。

### audit8 非阻塞建议收口

- **脱敏转义/双重编码**（`main.py`）：`_SECRET_JSON_RE` 的值匹配改为 `(?:\\.|[^"\'\\])*`，键/值引号允许前置反斜杠转义形态，补齐 `{"api_key": "abc\"dEf987654"}` 与 `{\"api_key\": \"DOUBLE_ESC_999\"}` 两类漏网；`verify.py` `SEC-10` 样本与 `tests.py` 均加入回归断言。
- **筛选否定词「不要」**（`main.py` `_NEG_PATTERNS` 与 `demo.html` `NEG_PATTERN`）：两端同步加入 `不要`，`"AI评测 不要剪辑"` 判 `PASS`、`"AI评测 不要剪辑 负责剪辑"` 判 `REJECT`；`tests.py` 增加断言，`verify.py` `SCR-04` 回归列表增至 16 条，`SCR-06` Node 实测同步覆盖并与 `main.py` 100% 一致（42/42）。
- **`verify.py` 子进程字节码隔离**：`t_sec06` 为 `harness.py`/`app.py` 子进程注入临时目录 `PYTHONPYCACHEPREFIX`，运行后仓库根目录不再产生 `__pycache__`；`tests.py` 增加对应回归检查。
- **清理无效断言**（`verify.py`）：删除 `assert "SUITES" or True`，保留其后真实的 `SUITES.get("tests.py", {})` 返回码校验；`tests.py` 增加回归检查。
- **验收报告忽略项**（`verify.py` `DOC-04`）：历史审计文档跳过名单补充本轮 `audit8.md`（与既有 `audit7.md`/`spec.md`/`FIXED.md` 同级处理，源码与配置仍全量扫描）。

## 实际执行的验证

```text
$ python3 -m py_compile main.py harness.py app.py agent_eval.py tests.py eval.py verify.py
exit 0

$ sh -n watchdog.sh
exit 0

$ python3 eval.py
10/10 passed (exit 0)

$ python3 agent_eval.py
12/12 agent-eval passed (exit 0)

$ python3 tests.py
round 7 audit7 + round 8 audit8 regression tests passed (exit 0, 全部断言 OK)
```

`python3 verify.py --json` 与 `python3 verify.py --strict --json` 均已真实执行并 exit 0；以下为 `--strict --json` 的核心摘要（离线环境 `EVL-05` 为 SKIP）：

```text
GATE: 37/37 passed | SOFT: 10/11 passed (1 skipped) | Score estimate: 9.85/10.00 | Verdict: GO
```

```json
{
  "gate_passed": 37,
  "gate_total": 37,
  "soft_passed": 10,
  "soft_total": 11,
  "soft_skipped": 1,
  "score_estimate": 9.85,
  "verdict": "GO",
  "strict": true,
  "exit_code": 0,
  "snapshot_unchanged": true,
  "dimensions": {
    "SEC": {"score": 3.0, "weight": 3.0, "bool": true},
    "PRT": {"score": 1.5, "weight": 1.5, "bool": true},
    "MEM": {"score": 1.0, "weight": 1.0, "bool": true},
    "SCR": {"score": 1.25, "weight": 1.25, "bool": true},
    "EVL": {"score": 1.1, "weight": 1.25, "bool": true},
    "HYG": {"score": 1.0, "weight": 1.0, "bool": true},
    "DOC": {"score": 1.0, "weight": 1.0, "bool": true}
  }
}
```

`python3 verify.py`、`python3 verify.py --strict` 均 exit 0；`verify.py` 及其子进程通过 `PYTHONPYCACHEPREFIX` 将字节码写入临时目录，运行后仓库根目录无新增/改动运行时文件、无 `__pycache__` 目录。
