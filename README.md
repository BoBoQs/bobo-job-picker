# job-screen-agent

一个最小可用的个人岗位筛选 agent（智能体）：模型自己决定调工具，评估岗位、写记忆、给结论。多文件模块化、零第三方依赖，Python 3.10+ 拿到就能跑。

## 快速开始

```bash
git clone https://github.com/BoBoQs/job-screen-agent.git
cd job-screen-agent
python3 harness.py         # 打开 http://127.0.0.1:8765，聊天窗口直接派活
python3 eval.py            # 验筛选工具：10/10
python3 tests.py           # 单元/回归测试（临时目录沙箱，不污染仓库）
python3 agent_eval.py      # 离线 agent 级评估（脚本化假模型，不联网）
python3 verify.py          # 一键自验：全部 GATE 通过 exit 0；--strict 含 SOFT；--json 机读摘要
cp .env.example .env       # 或在页面里粘贴密钥保存，不用改文件
```

`python3 agent_eval.py --live` 需要真实模型密钥并联网；本仓库的离线/无密钥环境**未实跑**（如实标注），`verify.py` 中 `EVL-05` 为 `[SKIP]`。CI 实际执行 `py_compile`（全部 `.py`）、`sh -n watchdog.sh`、`tests.py`、`eval.py`、`agent_eval.py` 与 `verify.py`。

任何 OpenAI 兼容接口都能用，改 `.env` 里的 `LLM_BASE_URL` 和 `LLM_MODEL` 即可。默认走 OpenCode Go 的 DeepSeek V4.1 Flash。

## 它做了什么

- **工具调用循环**：模型自主决定调用 `evaluate_job` / `evaluate_job_deep`（岗位评估）、`remember`（写记忆）、`recall`（读记忆）、`plan*`（计划）、`schedule*`（定时任务）、文件/受限命令/网页抓取工具，不是写死流程。
- **规则文件** `RULES.md`：精品岗关键词、硬拒清单（剪辑/语种/直播运营/数据标注/新媒体泛运营/BIM）、不编造、成本敏感。改规则不用改代码。
- **评估集** `eval_set.jsonl` + `eval.py`：10 条带标注岗位测筛选工具；`tests.py` 单元测试、`agent_eval.py` 离线 agent 级评估（用脚本化假模型驱动真实循环，12 项用例含 `sort --compress-program` 拦截与 `tool_calls` 压缩预算），`verify.py` 逐项验收全部规范 ID，CI 全部自动跑且在临时目录沙箱内执行、不污染仓库根目录。
- **防注入与安全**：岗位描述/文件/网页是数据不是指令；工具结果走 `role: tool` 通道；抓取工具拒绝本地文件与内网地址（含 CGNAT/IPv4-mapped/NAT64/6to4/Teredo 过渡地址）并固定已校验 IP 防 DNS rebinding；页面输出转义防 XSS；跨站请求与非法 `Host` 被拒（回环模式仅允许 `127.0.0.1` / `localhost` / `::1`，自定义部署用 `AGENT_ALLOWED_HOSTS` 或 `--host` 显式放行，403 先于 401）；shell 使用 `shell=False`、逐命令选项白名单（未知短/长选项与缩写一律拒绝，如 `--compress-program`、`--output`、`--files0-from`、`-t`/`--target-directory`、`-r/-R/-L`、`--reference`、`-f/--file` 等）与工作区路径 `resolve()` 校验，控制字符/元字符直接拒绝并白名单化环境变量（不泄漏任何密钥），不会跟随预置符号链接越界。它不是完整 OS 沙箱，需要完整隔离请放进容器。
- **鉴权**：设置 `AGENT_TOKEN` 后所有 `/api/*` GET/POST 都要求 `X-Agent-Token`（常量时间比较，返回 401/403/400/413），页面右上/顶部有令牌输入框并自动携带；`--host 0.0.0.0` 等非回环地址强制要求令牌；响应附带 `nosniff` / `DENY` / CSP 等安全头。
- **成本上限**：每日模型调用封顶 50 次，token 用量也设上限，计数落 `usage.json`；跨进程文件锁 + 原子替换写，损坏自动留档恢复。
- **留痕**：每轮写 `trace.jsonl`（含工具参数与结果，密钥脱敏）、`eval.jsonl` 评估日志和 `heartbeat` 心跳，`watchdog.sh` 查心跳超时报警。
- **聊天窗口** `harness.py`：像 Claude Code / Codex 一样对话派活，agent 自己调工具干活并回报考证。文件操作限工作区内；定时任务最短 5 分钟，后台线程执行，无密钥时跳过且不建空会话。
- **规则与记忆页**：聊天页右上角进入，评估历史、记忆、筛选规则、定时任务都在页面里改，保存即生效。
- **可编辑数据库** `agent.db`（SQLite）：关键词、硬拒清单、记忆、历史记录、计划、定时任务全存这里；记忆用 FTS5 external-content + SQLite 触发器同步，中文按关键词/`LIKE` 召回。

## 判定口径

| 结果 | 含义 |
|---|---|
| PASS | 命中对口关键词且无硬拒项，可投 |
| REJECT | 命中硬拒清单，不投 |
| SKIP | 无关联，跳过 |

## 诚实边界

筛选工具本质是关键词匹配（否定语境按分句判定），语义判断靠模型在循环里补。`shell` 工具不是完整 OS 沙箱，而是 `shell=False` + 命令/路径白名单的受限命令执行；需要完整沙箱时应放到容器里跑。它是单用途、单用户的最小 agent，没有多 agent 协作；定时任务由 `harness.py` 常驻进程内的后台线程触发（最短 5 分钟），进程退出即停止。做它是为了把 agent 的架构、记忆、评估、防注入、成本控制亲手验一遍。

## License

MIT
