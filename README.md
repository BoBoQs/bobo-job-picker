# job-screen-agent

一个最小可用的个人岗位筛选 agent（智能体）：模型自己决定调工具，评估岗位、写记忆、给结论。单文件、零依赖，Python 3.10+ 拿到就能跑。

## 快速开始

```bash
git clone https://github.com/BoBoQs/job-screen-agent.git
cd job-screen-agent
python3 harness.py         # 打开 http://127.0.0.1:8765，聊天窗口直接派活
python3 eval.py            # 验筛选工具：10/10
cp .env.example .env       # 或在页面里粘贴密钥保存，不用改文件
```

任何 OpenAI 兼容接口都能用，改 `.env` 里的 `LLM_BASE_URL` 和 `LLM_MODEL` 即可。默认走 OpenCode Go 的 DeepSeek V4.1 Flash。

## 它做了什么

- **工具调用循环**：模型自主决定调用 `evaluate_job`（岗位评估）、`remember`（写记忆）、`recall`（读记忆），不是写死流程。
- **规则文件** `RULES.md`：精品岗关键词、硬拒清单（剪辑/语种/直播运营/数据标注/新媒体泛运营/BIM）、不编造、成本敏感。改规则不用改代码。
- **评估集** `eval_set.jsonl` + `eval.py`：10 条带标注岗位测筛选工具；`tests.py` 单元测试覆盖路径逃逸、抓取拦截、数据库读写，CI 自动跑。
- **防注入与安全**：岗位描述是数据不是指令；工具结果走 `role: tool` 通道；抓取工具拒绝本地文件与内网地址；页面输出转义防 XSS；跨站请求被拒；命令执行环境剔除密钥。
- **成本上限**：每日模型调用封顶 50 次，计数落 `usage.json`。
- **留痕**：每轮写 `eval.jsonl` 评估日志和 `heartbeat` 心跳，`watchdog.sh` 查心跳超时报警。
- **聊天窗口** `harness.py`：像 Claude Code / Codex 一样对话派活，agent 自己调工具干活并回报考证。工具：执行命令、读写文件、列文件、抓取网页、评估岗位、记忆。岗位描述可以粘贴文本，也可以丢链接让它抓。文件操作限工作区内。
- **规则与记忆页**：聊天页右上角进入，评估历史、记忆、筛选规则都在页面里改，保存即生效。
- **可编辑数据库** `agent.db`（SQLite）：关键词、硬拒清单、记忆、历史记录全存这里，页面改或直接用 SQLite 工具改都行。

## 判定口径

| 结果 | 含义 |
|---|---|
| PASS | 命中对口关键词且无硬拒项，可投 |
| REJECT | 命中硬拒清单，不投 |
| SKIP | 无关联，跳过 |

## 诚实边界

筛选工具本质是关键词匹配，语义判断靠模型在循环里补。它是单用途、单次运行的最小 agent，不会自己定时醒来，也没有多 agent 协作。做它是为了把 agent 的架构、记忆、评估、防注入、成本控制亲手验一遍。

## License

MIT


Tools: evaluate_job, evaluate_job_deep (two-stage semantic), plan/plan_get/plan_update, schedule/schedule_list/schedule_pause/schedule_delete, fetch_url, shell (workspace-confined), read/write/list files, remember/recall (FTS5+LIKE). Set AGENT_TOKEN to require X-Agent-Token on POST. Eval: `python3 agent_eval.py` (offline) and `--live` (real model).
