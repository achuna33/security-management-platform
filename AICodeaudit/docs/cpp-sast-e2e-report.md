# CPP_SAST 功能嵌入测试报告（2026-11-16/17）

四层验证全部通过：L1 引擎单测 → L2 真实 worker 进程 → L3 Docker 栈全链路 E2E → L4 回归。
顺带修复两个引擎实现缺陷（见文末）。执行脚本：`scripts/e2e/cpp-sast-e2e.sh`（可重复执行）。

## L1 — 后端引擎嵌入单测（纯 Mockito，零外部依赖）

| 测试类 | 用例数 | 覆盖 |
|---|---|---|
| `CppStaticAnalysisEngineTest` | 5 | capabilities 不虚报 / **submit fail-closed（verify fail 记账）** / submit 全链路（CLI facts→FactMapper→图/finding 落库 verify→complete）/ 候选驱动 maxCallDepth=12 / 语言守卫 |
| `CppAnalysisWorkerClientTest` | 6 | MockRestServiceServer：POST→poll→logs→result 全链 / FAILED 带 warnings 根因 / 轮询失败落盘 poll 段 / CLI spawn 失败落盘 / sanitizeRunId / localAvailable 真实脚本校验 |
| `CppSastRuleConfigMigrationTest` | 1 | H2：14 条 language='cpp' 种子入库、幂等重跑、severity/rule_type 漂移对齐、非 cpp 行不触碰 |
| `WorkerContractConformanceTest` | 7(+1) | 新增 golden `analysis-result.cpp-with-chains.json`（CPP_SAST + `cpp:` logicalId + source→sink evidence）生成并对拍 |

## L2 — 真实 worker 进程集成（Assumptions 环境门禁，本机 venv python 实跑）

| 测试类 | 结果 | 覆盖 |
|---|---|---|
| `CppWorkerCliTaintTest` | 3/3 | 真实 CLI 子进程：14 规则全命中 + safe.c 零误报 + `--enabled-rules` 过滤 + CGI 源 WEB_REQUEST/50 基分档 |
| `CppHttp202Test` | 1/1 | 真实 `--serve`（:18099，带 token）：无 token 401 → 提交 202 → 轮询 result COMPLETED + `cpp-facts-v1` + ≥14 findings |

环境缺失时合法 SKIP（`Assumptions`），不虚绿；解释器可用 `-Dcpp.worker.python=` 覆盖。

## L3 — Docker 栈全链路 E2E（核心结论：**嵌入成立**）

栈形态：既有 aicodeaudit compose 栈（13 服务）叠加 `docker-compose.cpp-deep.yml`；
backend 重建为含 CPP_SAST 接线的镜像（`aicodeaudit-backend:cpp-e2e`，宿主 18083——18082 有
Docker Desktop 端口代理残留，见"环境备注"）。启动确认：`[CPP_SAST] 规则种子完成 新增=14`。

`scripts/e2e/cpp-sast-e2e.sh` 全链路（登录→system→project(language=cpp)→project-config
(engine=CPP_SAST)→zip fixtures→`/api/scan-tasks/ingest`→轮询→断言）：

| 断言 | 结果 | 数据 |
|---|---|---|
| 任务终态 | PASS | `success`，engine requested/effective 均为 `CPP_SAST`，completeness=COMPLETE，端到端 ~5s |
| findings 落库 | PASS | **18 条**（CRITICAL 4 / HIGH 8 / MEDIUM 6），**12 个漏洞类型全覆盖**，与 worker 门禁单测逐条对应 |
| Neo4j 调用图 | PASS | `:Method` 节点 **25**（language=cpp）；`CALLS` 边 **14**（含 call-by-name 补边） |
| worker 日志通道 | PASS | `/api/audit-tasks/{id}/worker-logs` 含 `# 引擎=CPP_SAST` 通道段 |

**fail-closed 负向验证**：停止 cpp-analysis-worker 容器后提交任务 → 终态 `failed`
（error「扫描引擎执行失败」），**未静默回落 Java INTERNAL**——安全语义成立。验证后 worker 已恢复。

## 顺带修复的实现缺陷

1. **`CppStaticAnalysisEngine` fail 双记账**：`failClosed` 抛出的 IOException 被外层 catch
   二次捕获，`analysisRunService.fail` 对同一 run 记账两次（C#/Python 同构引擎同病）。
   已加 `failedRuns` 防重集合并以单测锁定。
2. **`CppSastRuleConfigMigration.tableExists` H2/元数据兼容**：`getTables(catalog,...)`
   单查小写在 H2 下恒 false → 种子静默跳过。改为 PHP 版同款 null-catalog + 大小写双查。

## 环境备注（交付现场态）

- backend 容器现运行 `cpp-e2e` 镜像、宿主端口 **18083**（临时 image-override 片段
  `/tmp/cpp-e2e-image.yml`）。18082 被 Docker Desktop 端口代理残留占用（无容器发布它，
  `lsof` 仅见 CLOSED 残留）——重启 Docker Desktop 后可释放，届时去掉临时片段 `up -d` 即回 18082。
- E2E 期间清理了一个 3 个月前 Exited 的幽灵容器（`security-agent-reviewer-...`，端口绑定泄漏源）。
- E2E 数据留档：project 205-212 / task 621-628（`e2e-cpp-*` revision），可经管理端清理。

## 复跑方式

```bash
# 栈（cpp overlay 叠加态已在跑）：
./scripts/e2e/cpp-sast-e2e.sh http://127.0.0.1:18083
# 单测（L2 需带 venv python）：
cd backend-scan-orch && mvn test -Dtest='Cpp*' -DargLine="-Dcpp.worker.python=<venv>/bin/python"
# worker 侧：cd cpp-analysis-worker && python3 -m unittest discover -s tests
```
