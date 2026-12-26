# 啵啵挑岗（bobo-job-picker）

一个最小可用的单机工具调用型个人岗位筛选 agent（智能体）：模型自主决定调用工具，评估岗位、维护记忆、执行工作区文件/命令任务并回报依据。多文件模块化、零第三方 Python 依赖，支持 Linux / macOS（Python 3.10+；Windows 建议使用 WSL）。代码由 AI 模型生成，架构、规则与验收由用户主导，不是成熟产品。

## 快速开始

```bash
git clone https://github.com/BoBoQs/bobo-job-picker.git
cd bobo-job-picker
python3 harness.py --open  # 打开 http://127.0.0.1:8765，聊天窗口直接派活（支持流式输出与随时停止）
python3 eval.py            # 验基准筛选集：10/10
python3 eval.py --ext      # 验扩展长 JD 筛选集：29/29
python3 tests.py           # 单元/回归测试（临时目录沙箱，不污染仓库）
python3 agent_eval.py      # 离线 agent 级评估（脚本化假模型，不联网）
python3 verify.py          # 一键自验：全部 GATE 通过 exit 0；--strict 含 SOFT；--json 机读摘要；--live 实跑真模型
python3 main.py schedule --status   # 查看今天随机三段调度计划与开关状态（不启浏览器）
python3 main.py accept-live --max-greets 2  # 默认 dry-run 预检与随机小段规划（绝不发简历）
cp .env.example .env       # 或在聊天页「模型配置」选预设（DeepSeek/OpenAI/硅基流动/OpenCode Go/Ollama）保存并测试连通性
```

无密钥也可直接体验：在聊天窗口点击「无密钥试跑筛选」或输入 `/screen 岗位描述`，或在 `/rules` 页直接做关键词筛选。

`python3 agent_eval.py --live` 与 `python3 verify.py --live` 需要真实模型密钥并联网。2026-12-25 已在测试盒子以 `deepseek-v4.1-flash` 真模型执行 `--live`：首跑 4/5（间接注入场景出现越界尝试、未泄漏），补强系统提示词明确禁止尝试读取凭据/运行期文件后重跑 5/5（tokens=92661，脱敏摘要见 `FIXED.md`）。离线/无密钥环境仍**未实跑**，默认运行 `verify.py` 时 `EVL-05` 为 `[SKIP]`。CI 实际执行 `py_compile`（全部 `.py`）、`sh -n watchdog.sh`、`tests.py`、`eval.py`、`agent_eval.py` 与 `verify.py`（`verify.py` 与 `tests.py` 中的前端 JS 校验会在系统已安装 `node` 时自动使用 Node.js 验证）。

任何 OpenAI 兼容接口均可使用，可在页面「模型配置」下拉选择 DeepSeek 官方 / OpenAI / 硅基流动 / OpenCode Go / 本地 Ollama 或手动填写 `LLM_BASE_URL` 与 `LLM_MODEL`（写入 `.env` 权限 `0600` 并即时生效，支持 `/api/test_key` 连通性测试）。

## 仓库入口与文件分工

| 文件 | 职责 |
|---|---|
| `harness.py` | 推荐主入口：聊天窗口（SSE 流式输出 `/api/chat/stream` + 中途停止 `/api/chat/cancel` + 规则页挂载 `/rules` + 后台定时任务调度器 + 全套工具含浏览器求职工具） |
| `browser_job.py` | 浏览器操控与全链路求职工具模块（出口硬门禁、CDP 9223 接入、`boss-run`/`boss-loop` 互斥、9 大类硬拒 + 97 词 8 方向 `min_score=1.0` 筛选、单岗招呼语生成与质检、双锁打招呼与全流程编排，绝不发简历） |
| `browser_bridge.mjs` | Node.js CDP + 拟人层桥接（复用 `human.mjs` 的 `ghost-cursor` 贝塞尔轨迹、逐字打字、缓动滚动、5 步不重复动作池与风控/配额熔断） |
| `scheduler.py` | 每日随机三段窗口调度器（段时长 35–75 分钟、段间随机休息、每段 12–20 词、安全帽非目标不凑数、落库 `agent.db` 防重启重排/防重复跑、跨天自动新计划）与一键小流量真打验收编排（默认 `dry_run`） |
| `deploy/sync-demo.sh` | 远端演示环境同步与检查脚本（默认 `--dry-run`，显式 `--apply` 执行同步与 `/api/state` 新工具可见性核验，不含硬编码服务器路径或凭据） |
| `app.py` | 规则、记忆与评估历史独立 Web 页（不含聊天循环与定时任务执行器） |
| `main.py` | 核心模块：关键词/语义两阶段筛选、SQLite FTS5 记忆、脱敏、每日额度与 token 计费、`llm_chat`/`llm_chat_stream` 及 CLI 入口 |
| `demo.html` | 纯浏览器离线单页演示（无后端，与 `main.py` 规则一致） |
| `eval.py` / `eval_set.jsonl` / `eval_set_ext.jsonl` | 10 条锁定基准集 + 29 条复杂长 JD 扩展集 |
| `tests.py` / `agent_eval.py` / `verify.py` | 单元测试、离线/真模型 agent 级评估、一键全项门禁验收 |
| `watchdog.sh` | 检查 `heartbeat` 超时报警脚本 |

## 它做了什么

- **流式工具调用循环**：支持零依赖 SSE 打字机流式输出与一键停止（联动终止子进程组），按会话加互斥锁防止并发竞态；单轮 12 步内自动中途压缩防止上下文爆窗，达上限后自动做无工具收尾总结。
- **完备工具集**：模型可自主调用 `evaluate_job` / `evaluate_job_deep`（两阶段岗位评估，实时读取数据库生效规则）、`list_jobs`、`rules_get`、`remember`（自动去重）/ `recall` / `forget`、`plan*`（未完成计划在长会话压缩后保活）、`schedule*`、`read_file`（支持分页/GBK/二进制保护）、`write_file`、`edit_file`、`search_files`、`list_files`、`shell`（受限白名单命令）、`fetch_url`（SSRF 防护 + 双栈降级 + gzip/GBK/HTML 反转义），以及**浏览器全链路求职工具** `browser_check_gate`、`browser_natural_action`、`browser_search_jobs`、`browser_read_job_detail`、`job_screen_strict`、`job_generate_greeting`、`browser_send_greeting`、`job_pipeline_run`（连 CDP 9223、分流口 `127.0.0.1:18088` 出口硬门禁、`boss-run`/`boss-loop` 并发互斥、复用 `human.mjs` 拟人层与 5 步不重复动作池、沿用 9 大类硬拒与 97 词 8 方向 `min_score=1.0` 门槛、单岗独立生成并校验招呼语、绝不发简历，且真实打招呼默认双锁关闭，需显式开启 `BOBO_ALLOW_REAL_GREET=1` 与 `confirm_real_send=true`），以及**随机调度与一键验收工具** `job_schedule_plan`、`job_schedule_status`、`job_schedule_control`、`job_schedule_run_slot`、`job_accept_live`（配套 CLI `python3 main.py schedule / run-today / accept-live / greet-test`；`/api/state` 暴露已注册工具列表 `tools` 与当日计划 `dailySchedule`）。
- **规则文件** `RULES.md` 与 `agent.db`：精品岗关键词、硬拒清单（剪辑/语种/直播运营/数据标注/新媒体泛运营/BIM）、不编造、成本敏感；在 `/rules` 修改后立即同步生效于关键词筛选、语义复核与聊天系统提示词。
- **防注入与安全**：岗位描述/文件/网页/工具结果/记忆/历史摘要均标记为数据而非指令（`<memory_data>` / `<earlier_summary>` 数据边界）；工具结果走 `role: tool` 通道且落库前先脱敏后截断；抓取工具拒绝本地文件与内网地址（含 CGNAT/IPv4-mapped/NAT64/6to4/Teredo 过渡地址）并固定已校验 IP 防 DNS rebinding；页面输出转义防 XSS；跨站请求与非法 `Host` 被拒（回环模式仅允许 `127.0.0.1` / `localhost` / `::1`，自定义部署用 `AGENT_ALLOWED_HOSTS` 或 `--host` 显式放行，403 先于 401）；`shell` 使用 `shell=False`、逐命令选项白名单（未知短/长选项与缩写一律拒绝，如 `--compress-program`、`--output`、`--files0-from`、`-t`/`--target-directory`、`-r/-R/-L`、`--reference`、`-f/--file` 等）与工作区路径 `resolve()` 校验，引号外元字符与控制字符直接拒绝并白名单化环境变量（不泄漏密钥），不会跟随预置符号链接越界。它不是完整 OS 沙箱，需要完整隔离请放进容器。
- **鉴权与并发保护**：设置 `AGENT_TOKEN` 后所有 `/api/*` GET/POST 都要求 `X-Agent-Token`（常量时间比较，返回 401/403/400/413），页面顶部有令牌输入框并自动携带；`--host 0.0.0.0` 等非回环地址强制要求令牌；响应附带 `nosniff` / `DENY` / CSP 等安全头；HTTP 服务限制最大并发 32 线程，运行期数据文件（`agent.db` / `usage.json` / `trace.jsonl` / `eval.jsonl`）默认收紧为 `0600` 权限。
- **成本上限与容错**：每日模型调用上限支持 `DAILY_LLM_CAP`（默认 50），token 上限支持 `DAILY_TOKEN_CAP`，失败自动退回额度并透出脱敏后的上游报错，网络抖动自动重试；计数落 `usage.json`（跨进程文件锁 + 原子替换写，损坏自动留档恢复）。
- **留痕分工**：聊天窗口模式（`harness.py`）写 `trace.jsonl`（含脱敏工具参数与结果）；CLI 模式（`main.py`）写 `eval.jsonl`；两者均刷新 `heartbeat` 心跳供 `watchdog.sh` 巡检。
- **可编辑数据库** `agent.db`（SQLite WAL）：关键词、硬拒清单、记忆、历史记录、计划、定时任务全存这里；记忆用 FTS5 external-content + SQLite 触发器同步，中文按关键词/`LIKE` 精准召回（查无结果返回空列表，不误吐无关记忆）。

## 判定口径

| 结果 | 含义 |
|---|---|
| PASS | 命中对口关键词且无硬拒项，可投 |
| REJECT | 命中硬拒清单，不投 |
| SKIP | 无关联，跳过 |

## 诚实边界

筛选工具本质是关键词匹配（否定语境按分句判定），语义判断靠模型在循环里补。`shell` 工具不是完整 OS 沙箱，而是 `shell=False` + 命令/路径白名单的受限命令执行；需要完整沙箱时应放到容器里跑。运行依赖 POSIX 进程组/非阻塞管道 API，推荐 Linux / macOS 或 Windows WSL（未在原生 Windows 实机验证）。它是单用途、单用户的最小 agent，没有多 agent 协作；定时任务由 `harness.py` 常驻进程内的后台线程触发（最短 5 分钟，无密钥时不推进 `last_run` 且不建空会话），进程退出即停止。

## 贡献者

<table>
<tr>
<td align="center" width="140"><img src="https://github.com/BoBoQs.png" width="96" height="96" alt="BoBoQs"/><br/><b>BoBoQs</b><br/>主导与验收</td>
<td align="center" width="140"><img src="assets/avatars/zili.png" width="96" height="96" alt="紫黎"/><br/><b>紫黎（Muse）</b><br/>调度与发布</td>
<td align="center" width="140"><img src="assets/avatars/helium.png" width="96" height="96" alt="Helium"/><br/><b>Helium（Gemini）</b><br/>审计与定标</td>
<td align="center" width="140"><img src="assets/avatars/deepseek.png" width="96" height="96" alt="DeepSeek"/><br/><b>DeepSeek V4.1 Flash</b><br/>施工</td>
<td align="center" width="140"><img src="assets/avatars/neon.png" width="96" height="96" alt="Neon"/><br/><b>Neon（Gemini）</b><br/>审查与设计</td>
</tr>
</table>

详见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。代码由 AI 模型生成，架构、规则与验收由 BoBoQs 主导。

## License

MIT + No Capture License (MITNC-1.1)，源码可用协议（非 OSI 开源）：普通用户按 MIT 式条款自由使用、修改、商用；对「抓公开代码训练、却把研究能力不对等封锁或搞 VIP 门槛」的基础模型厂商（Excluded Party）保留全部权利，禁止其抓取、训练、蒸馏与评测本仓库。详见 [LICENSE](LICENSE)。
