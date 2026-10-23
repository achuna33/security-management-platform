# ai_mem 0.12.0 `ctf-audit-memory` 技能工作流程分析

> 分析对象：`ai_mem-0.12.0`（Python 包，21 个 MCP 工具 + 1 个 resource，自带跨六端分发的安全审计 Skill）
> 分析方式：静态阅读 `workflow/`、`client-skills/`、`src/ai_mem/`、`scripts/`、`tests/`，未运行目标程序、未修改目标目录。

---

## 0. 一句话结论

这个"技能"本质上不是"教模型怎么挖洞"的提示词，而是一套**围绕"证据 / 覆盖 / 完成声明"的状态机 wrapper**：

- **提示词层**负责"约束声明"（什么算证据、什么算读完、什么不能说完成）；
- **MCP 工具层**负责"硬校验"（记账格式、快照关联、状态机门槛、脱敏、防伪造）；
- **分发层**负责把同一套 workflow 逐字节物化到 Cursor / Codex / Claude Code / Grok / Kimi / pi 六种客户端。

它的核心设计口号写在 `workflow/ctf-audit-memory.md:6-10`：**constrain claims, not reasoning** —— 管住"结论能不能说"，不管"思路该怎么走"。

---

## 1. 端到端流程总图

```
用户请求
  │
  ├─[门槛1] 意图判定：只有"明确目标 + 明确安全审计意图"或显式调用才进入
  │         普通 review / 修 bug / 维护 / 装环境 / 查记忆 → 不触发
  │
  ├─[门槛2] 必须由用户确认项目名（唯一强制交互点）
  │         确认前：禁止调用任何 audit MCP 工具，禁止读目标源码
  │
  ├─[门槛3] audit_checkpoint(stage="start", mode=auto|fresh|continue, target=objective)
  │         → 返回 continuation 模式 / name-conflict / fresh-blocked
  │
  ├─ 读 references：coverage-completeness.md（必读）+ language-profiles 路由
  │
  ├─ 盘点：audit_source_inventory(root_path) → file-manifest-v1 + snapshot id
  │
  ├─┌──── 自适应审计循环（无强制 Phase 0-4，可交错）─────────────┐
  │  │ 选最高价值未解问题                                        │
  │  │   → 收集静态/动态证据，证明或推翻 gate                     │
  │  │   → audit_source_next → audit_source_read（≤200 行/24000 字符，登记字节回执）
  │  │   → audit_source_review（单元级 reviewed/blocked）
  │  │   → update_coverage（file / branch / sink / surface 逐行记账）
  │  │   → save_memory / update_memory（三维状态 + 请求包 + 脱敏）
  │  │   → find_chains / find_chain_gaps（重算优先级）
  │  │   → 继续或 pivot（未完成范围留成 todo 债务，不许静默丢弃） │
  │  └──────────────────────────────────────────────────────────┘
  │
  └─ 收尾：summary-{project}-rN → find_chains/gaps → render_graph
          → audit_doctor（清 ERROR）→ audit_checkpoint(stage="finish")
          → 15 项 gate 全过 = READY，否则 PARTIAL + 具体债务清单
```

---

## 2. 入口：三重门槛（这是工作流的"准入控制"）

### 2.1 意图门槛（`ctf-audit-memory.md:96-115`）
- **触发**：显式调用（Codex `$ctf-audit-memory`、Claude `/ctf-audit-memory`、Kimi `/skill:ctf-audit-memory`、Cursor `@ctf-audit-memory`），或"当前消息既给出目标、又明确要求安全/漏洞代码审计"。
- **不触发**：普通代码分析、code review、质量检查、修 bug、重构、MCP/Skill/工具维护、安装部署、记忆/状态/会话查询 —— **即使出现"代码审计/审查/分析"字样也不算**；仅凭历史审计上下文也不算。
- 意图模糊（如"review 一下这段代码"）→ 按普通 review 处理或先问，**不得猜测进入**。

### 2.2 项目名门槛（`ctf-audit-memory.md:117-142`）
- 意图通过后，**必须先问**："本次审计使用什么项目名称？请提供一个稳定名称；同一套代码在不同 AI 或会话中请复用完全相同的名称。"
- **在用户确认前**，禁止调用 `audit_checkpoint`、`list_memories`、`search_memory`、`read_memory` 等任何审计 MCP 工具，也禁止读目标源码/部署产物。
- 项目名不能推断、翻译、slugify，也不能加客户端/模型后缀 —— 目的是让六个端审同一套代码时落到同一个项目记忆下。
- 续审（"继续/continue"）复用已确认的 target/scope/name/objective，不重复问。

### 2.3 启动检查点门槛（`server.py:2756`）
`audit_checkpoint(project, stage="start", mode="auto"|"fresh"|"continue", target_language="auto", target=<用户目标>)`

| 返回 | 含义 | 强制动作 |
|---|---|---|
| 正常 start | 已持久化 `.audit-contexts/<sha256>.json` | 读取必需的 map/cover/summary（续审）并提供 gap 优先级 |
| `mode=name-conflict` | auto 模式发现该项目名已有记忆 | **停下来问用户**：复用（`mode=continue`）还是改名（`mode=auto`）；答复前禁止 save/update/delete/chain |
| `mode=fresh-blocked` | fresh 模式但项目已有记忆 | 必须先重置项目或换新项目名，否则不算"公平新鲜审计" |

---

## 3. 主循环：七个步骤，每步"产出什么 / 防什么"

### 步骤 1：盘点（inventory）
- 工具：`audit_source_inventory(project, root_path, exclusions)`（`server.py:2494`）
- 产出：`map-*` 记忆中的 `file-manifest-v1`（`inventory-status: open|complete`，每行 `path/scope: in|out/kind/evidence`，`scope=out` 必须给 reason）+ 一个 snapshot id。
- 同时枚举可调用体、语法分支、调用点（sidecar 只存摘要与位置，**不存源码副本**）。
- 防什么：防止"看一眼目录树就说审完了"。树/AST/调用图/字节码索引/grep 只算**发现索引**，不算读过。

### 步骤 2：队列循环（next → read → review）
- `audit_source_next`：从覆盖状态里返回**一个**确定的待审单元 + 必读范围 + 所属方法 + 兄弟分支。**筛选后的队列为空 ≠ 全局完成**。
- `audit_source_read`：按 snapshot/path/行范围返回源码，单次最多 200 行 / 24000 字符；返回的每个字节区间都被登记成"读取回执"（长单行可用 `next_column` 续读）。
- `audit_source_review`：登记 `pending|reviewed|blocked`。reviewed 要求：整单元字节已读、evidence 必须落在**已返回的字节区间内**且与单元重叠、`notes` 不能是占位词；调用点必须给 `targets=[{path,unit}]` 或 `boundary=dependency`（附真实版本与依赖语义）。
- `audit_source_status`：分页查看 `files|units|debt`，用于全局对账与交接。
- 防什么：防止虚构行号、防止"文件级结论替代方法/分支分析"、防止把 Java 本地调用伪装成第三方依赖、防止并发编辑覆盖（`review_revision` CAS）。

### 步骤 3：覆盖记账（update_coverage）
两个 schema（`coverage-completeness.md:355-386`）：

- `map-*` → **file-manifest-v1**：每个在范围内的文件一行。
- `cover-*` → **branch-ledger-v1**：
  ```
  unit: file=<manifest path>; branch=<id>:<outcome>|FILE; sink=<family>
  surface: <METHOD /path | kind:stable-id>; fanout: open|complete
  xref: open|complete (非 FILE 行强制); source_unit: <精确 id>; source_snapshot: <当前快照>
  depth: todo|shallow|deep; result: pending|clean|findings|blocked
  read: full|partial|decompiled|index-only; evidence: <file:line-range|namespace:id>
  ```
- 关键不变量：
  - **每个控制流/异常/配置/鉴权 outcome 单独一行**，安全分支不关闭兄弟分支；
  - 发现第一个漏洞/一次负测试只关闭它那一行（branch × sink）；
  - 一个 surface 的所有兄弟 sink 落实前 `fanout` 保持 `open`；
  - 所有非 FILE sink 行（含自定义 sink 名）`xref` 必须为 `open|complete`，直到调用方/动态注册核对完；
  - 每条语义行用 `source_unit` + **当前** `source_snapshot` 关联盘点结果，stale 快照要重审结论而不是机械换 digest；
  - `parse failure`、盘点上限、未读路径、未知动态边、`todo/shallow/blocked` 全部是**债务**，不能被静默转成 clean。

### 步骤 4：证据持久化（save_memory / update_memory）
- 新增事实用 `save_memory`；改已有事实先读 revision，再 `update_memory(expected_revision=...)` 局部更新（省略字段保持不变）。
- **三维正交状态**（`ctf-audit-memory.md:412-425`）：
  - `status: candidate|confirmed|false-positive|fixed`
  - `evidence_status: candidate|confirmed|refuted`
  - `exploit_status: blocked|partial|reproducible|complete`
  - `confirmed` 只证明证据成立，不等于可利用；`complete` 不能留未解 `needs`；假阳性必须同一更新里 `status=false-positive` + `refuted + blocked` + `provides=[]` + `provides_context={}`。
- **请求包机器校验**（`server.py:206` 起）：HTTP 必须放在独立 ```http``` 块，首行 `METHOD /path HTTP/1.1`、`Host: target.invalid`、headers、空行、完整 body；curl 块只允许一条 HTTP(S) curl；调用摘要不算请求包；不合格直接**拒绝落盘**。非 HTTP 用 `reproducer{protocol,setup,action,expected,observed}`，`observed` 只写真实观察。
- **脱敏**：真实域名/IP/hostname 在保存边界统一替换为 `target.invalid`（保留 scheme/port/path/query 结构，丢弃 userinfo），覆盖正文、description、code_evidence、reproducer、contexts，name/project 走标识符脱敏；`audit_doctor` 再用 `endpoint-unredacted` 复查。
- **产物分类**（`ctf-audit-memory.md:310-324`）：`map-{project}-structure`(map) / `cover-{project}`(cover) / `summary-{project}-r{N}`(summary) / `intel-*` / `vuln-*`，靠 **tags** 而不是名前缀识别。

### 步骤 5：组链（find_chains / find_chain_gaps）
- 能力用**字符串精确匹配**，不做同义词推断；`provides=["admin"]` 才满足 `needs: admin`。
- 语境化能力：`cap@{"instance":…,"version":…,"tenant":…,"principal":…}`，带语境后同名无语境版本降级为 `unresolved-context`，不闭合；`target.invalid` 只是请求占位符，不能当实例身份。
- `find_chains`（`store.py:1247`）：先反向裁剪（从 `provides` 命中目标的节点沿 `needs` 求闭包，剔无关节点）→ 前向 BFS（状态 `(path, caps)`）→ 命中后 `_minimal_causal_steps` 反向剔除"没被后续消费"的步骤（反向因果最小化）→ 按步数/严重度排序。
- `find_chain_gaps`：定点可达性 + 逐 need 找 provider/still_missing，证据未确认时插入 `evidence-confirmation` 伪缺口，输出 `next_gap_priorities`（≤8）。**它是问题队列，不是执行顺序**。
- 只允许 `evidence_status=confirmed` 的节点贡献能力；`fixed` / `false-positive` 不参与；candidate 只产生"缺口"。

### 步骤 6：图谱（render_graph）
- `render_graph(project, lang="both", include_fixed, open_browser)` → `graphs/<slug>.zh.html` / `.en.html`，三栏：漏洞清单 / 详情与请求包 / 通往 RCE 的路径（含"差哪一跳"、可能假链提示）。
- 安全处理：JSON 先序列化再把 `& < >` 与 U+2028/2029 转义（防 `</script>` 破出）、nonce CSP（`default-src 'none'`、`script-src 'nonce-…'`）、`html.escape`。

### 步骤 7：收尾（summary → doctor → finish）
固定顺序（`ctf-audit-memory.md:504-519`）：
```
持久化决定性证据与真实 cover
→ 按既有目标重算链/缺口，必要时刷新图
→ 更新累计 summary
→ audit_doctor 清掉所有 ERROR
→ audit_checkpoint(stage="finish")
→ 报告 READY 或诚实的 PARTIAL + 剩余债务
```

---

## 4. finish 的 15 项硬门槛（READY = 全部通过）

来源 `server.py:3004-3030`：`ready = all(checks.values())`，否则 `PARTIAL` 并输出 `missing` 与逐项修复提示。

| # | gate | 校验内容 |
|---|---|---|
| 1 | `start` | 该项目已有持久化的 start 检查点 |
| 2 | `map` | 存在 map 类记忆 |
| 3 | `cover` | 存在 cover 类记忆 |
| 4 | `summary` | 存在最新 `summary-{project}-r{N}` |
| 5 | `file_manifest` | 清单 `inventory-status=complete` 且行合法 |
| 6 | `manifest_coverage` | 每个 in-scope 文件都有 `branch=FILE + sink=inventory + depth=deep + result∈{clean,findings} + read∈{full,decompiled} + fanout=complete` 的闭包行；cover 文件必须登记为 scope=in；不能"覆盖了却标 out" |
| 7 | `entry_fanout` | 每个 surface 的 `fanout` 全为 complete |
| 8 | `sink_xref` | 所有非 FILE 行的 `xref=complete` |
| 9 | `evaluator_xref` | expression/template/script 类 sink 亦须 xref=complete |
| 10 | `source_ledger` | 每条盘点单元都有合法 `source_unit`+`source_snapshot` 关联，无 missing/invalid |
| 11 | `coverage_clear` | 行数>0，且 invalid/todo/shallow/blocked 全为 0 |
| 12 | `coverage_ledger` | 账本行严格符合 `branch-ledger-v1` schema |
| 13 | `graph_fresh` | 图谱 HTML 的 mtime ≥ 相关记忆文件 mtime（用磁盘时间而非 frontmatter，防老记忆通过） |
| 14 | `doctor` | `audit_doctor` 无 ERROR（summary-stale / endpoint-unredacted / capability-context-missing 等） |
| 15 | `source_coverage` | sidecar 覆盖 clear，且 track 的文件集合 == 清单 in-scope 集合 |

另有两条状态机约束：finish 前目标必须已用 `stage=start` 持久化（否则报 "objective changed"）；`PARTIAL` 是**合法的交接状态**，但不得被描述成"完成/全面覆盖"。

---

## 5. 持久化落地：机器上到底写了什么

| 位置 | 内容 | 作用 |
|---|---|---|
| `$AI_MEM_DIR/*.md` | 21 字段 frontmatter + Markdown 正文的记忆文件 | 事实库（人类可读、可 git） |
| `$AI_MEM_DIR/.audit-contexts/<sha256>.json` | 项目→mode/target/各类 schema 版本 | 跨会话恢复审计上下文 |
| `$AI_MEM_DIR/.source-coverage/*.json` | snapshot、files/reads（字节区间）/reviews | 源码覆盖账本（不存源码副本） |
| `$AI_MEM_DIR/graphs/*.zh.html` `.en.html` | 审计看板 | 人看的可视化 |
| `$AI_MEM_DIR/.java-indexes/*` | SQLite 索引（11 张表） | 大型/归档 Java 的发现后端 |
| `$AI_MEM_DIR/.trash` | 删除备份 | 防误删 |

健壮性：`revision=uuid4` 每次写都变，save 用 `expected_revision` 做 CAS；原子写 `mkstemp → fchmod 0600 → fsync → os.replace → fsync(dir)`；跨进程 `fcntl.flock`（拒 symlink）+ 进程内锁、多路径按序加锁防死锁；目录 0700。

`summary` 的绑定机制值得单独看：保存 summary 时计算 `base_digest = sha256(所有非 summary 记忆实质字段 + 源码覆盖文件 + target)`，`audit_doctor` 重算比对 —— 任何 finding/map/cover/源码状态变化都会让旧 summary 变 `stale`，finish 的 `summary` gate 随即失败。这是"总结不能脱离证据"的硬约束。

---

## 6. 设计内核：哪些是软约束，哪些是硬校验

**硬校验（工具会拒绝/降级）**
- 检查点状态机：start 先行、name-conflict / fresh-blocked、objective 变更须先持久化；
- 记忆写入：code_evidence 格式、reproducer 枚举与空字段、HTTP 请求包语法、false-positive 四件套、能力语境一致性；
- 脱敏：保存边界二次强制 `target.invalid`；
- 覆盖账本：行列数、枚举值、占位词（unknown/待定/none）拒收、`clean|findings` 必须 `depth=deep`、blocked 必须有具体原因；
- 源码关联：review evidence 必须落在已读字节区间且与单元重叠，FILE 不关闭子单元，`local_targets` 不得标 dependency；
- finish：15 项 gate + summary digest + 图谱新鲜度。

**软约束（只能靠模型自律，工具无法证明）**
- 是否真的触发、是否先问项目名；
- 返回的源码字节是否真的被"理解"（工具只证明交付了字节）；
- 兄弟分支矩阵是否真的补全、动态 caller 是否真的找全；
- 是否老老实实重审 stale 结论、是否用非地址 alias 而非 `target.invalid` 当身份；
- 是否克制住不去翻 `AI_MEM_DIR`、备份、图谱、历史会话抄答案。

这也解释了为什么 README 反复强调：**READY 只证明"账本与已交付源码对得上"，不证明理解、不证明动态覆盖穷尽、更不证明没有漏洞**。

---

## 7. 分发链：同一套 workflow 如何物化到六端

```
workflow/skill-entry.md（含 {{CLIENT_ADAPTER}} 占位，:41）
workflow/ctf-audit-memory.md（五端共享 playbook）
workflow/coverage-completeness.md 等 references
        │
        │ scripts/sync_client_workflow.py  （--write 全量重生成 / --check 逐字节查漂移，不一致 exit 1）
        ▼
client-skills/ctf-audit-memory/（SKILL.md + references/，供 Codex / Claude / Kimi / pi）
grok-skills/ctf-audit-memory/（grok 版适配器：search_tool → use_tool）
cursor-rules/*.mdc（alwaysApply:false）+ .cursor/rules/
        │
        │ scripts/pack.sh（先 --check → python -m build → verify_release.py 把 wheel 内 ai_mem/* 与 src 逐字节比对 → 组装便携目录 → 内嵌自包含 install.sh → zip）
        ▼
dist/ai-mem-0.12.0-portable.zip
        │
        │ 目标机 unzip → ./install.sh
        ▼
~/.local/share/ai-mem/{venv, mcp.* 片段, grok-fair-audit}
~/.ai-mem-ctf  ← 记忆目录（安装器显式注入 AI_MEM_DIR；server 自身缺省是 ~/.ai-mem）
+ 六端 MCP 配置（只改 ai-mem-ctf 条目，改前 .ai-mem-<UTC>.bak 0600 备份，原子写，拒 symlink）
+ 各端 Skill/rule 落点
```

六端调用与落点：

| 客户端 | 调用 | Skill/rule 落点 |
|---|---|---|
| Cursor | `@ctf-audit-memory` | `~/.cursor/rules/ctf-audit-memory.mdc` |
| Codex | `$ctf-audit-memory` | `~/.codex/skills/ctf-audit-memory/`（含 `agents/openai.yaml`） |
| Claude Code | `/ctf-audit-memory` | `~/.claude/skills/ctf-audit-memory/` |
| Grok Build | `/ctf-audit-memory` | `~/.grok/skills/ctf-audit-memory/` |
| Kimi Code | `/skill:ctf-audit-memory` | `${KIMI_CODE_HOME:-~/.kimi-code}/skills/…` |
| pi | 自动发现 | `~/.pi/agent/skills/…` |

install.sh 的交互：先扫描状态（not-installed / installed-current / installed-other / invalid），再逐端 `i` 装/更新、`u` 卸载、`s`/回车跳过；`--no-prompt` 或非 TTY 只扫描不写。配置路径可用 `CURSOR_MCP_CONFIG` / `CLAUDE_CODE_CONFIG` / `CLAUDE_DESKTOP_CONFIG` / `CODEX_CONFIG` / `GROK_CONFIG` / `KIMI_CONFIG` 覆盖。

产物入口（`pyproject.toml`）：`ai-mem`（MCP server）、`ai-mem-graph`（看板）、`ai-mem-live`（实时视图）。

---

## 8. 设计评价

**亮点**
1. **把"完成声明"做成可校验对象**，而不是靠模型自觉 —— 15 项 gate + summary digest + 图谱 mtime，是这套东西最硬的部分。
2. **证据与推理分离**：playbook 明确"不规定漏洞假设、阅读顺序、工具选择"，只规定 provenance/覆盖/完成口径，因此不会把审计变成死板的四阶段流水线。
3. **跨端同名项目**是刻意设计，让六个客户端审同一套代码时共享同一份记忆。
4. **防伪造链路完整**：字节级读取回执 + snapshot + revision CAS + 脱敏边界 + summary 绑定，几乎堵死了"编个行号就交差"。
5. **诚实边界写进产品**：PARTIAL 是合法交接，READY 明确不等于"没有漏洞"。

**代价与局限**
1. **记账成本很高**：每个分支一行、`xref`/`source_unit`/`source_snapshot` 三件套、review 必须引用已读字节 —— 小目标上开销可能超过审计本身。
2. **软约束仍是最大漏洞**：工具无法证明"读懂了"，所以一个模型完全可以满足所有格式要求而分析质量很差；这套体系只能保证"可核对"，不能保证"正确"。
3. **强绑定 ai-mem**：项目名、记忆、覆盖账本、链全部依赖这个 MCP server；MCP 不可用时只能降级为"未同步轮次 + 待保存清单"。
4. **`target.invalid` 的统一脱敏**会损失多实例区分度，必须靠人工 alias（`service-a`/`service-b`）补回，容易出错。
5. **默认路径不一致**（server 缺省 `~/.ai-mem` vs 安装器注入 `~/.ai-mem-ctf`）是隐式契约，手工配置客户端时容易踩。

**适用性**：适合"需要跨会话、跨客户端持续、且要对覆盖完整性负责"的安全审计（产品/服务/CTF 均可），不适合一次性小脚本审查 —— 那种场景直接读代码更快。

---

## 9. 关键文件索引

| 文件 | 作用 |
|---|---|
| `workflow/skill-entry.md` | Skill 入口模板（含 `{{CLIENT_ADAPTER}}`） |
| `workflow/ctf-audit-memory.md` | 五端共享主 playbook（519 行，准入门槛 + 证据契约 + 产物规范） |
| `workflow/coverage-completeness.md` | 覆盖完备性契约（633 行，file/branch/sink 账本） |
| `workflow/audit-tactics.md` | 可选战术（选题、gate 测试、组链、止损） |
| `workflow/language-profiles*.md` | 语言画像路由（Java/PHP/C# 三套专项，其余 Generic） |
| `src/ai_mem/server.py` | 21 个 MCP 工具 + `audit_checkpoint` 状态机（2756-3242） |
| `src/ai_mem/store.py` | 记忆存储、脱敏、`find_chains`(1247)/`find_chain_gaps`(1393) |
| `src/ai_mem/source_coverage.py` | 源码覆盖 sidecar（snapshot/reads/reviews） |
| `src/ai_mem/java_index.py` | Java 自适应字节码索引（direct vs managed，11 表 SQLite） |
| `src/ai_mem/graph.py` | 看板视图组装与 HTML 渲染（算法在 store.py） |
| `scripts/install.sh` / `pack.sh` / `sync_client_workflow.py` | 六端安装 / 便携打包 / workflow 物化与漂移检测 |
