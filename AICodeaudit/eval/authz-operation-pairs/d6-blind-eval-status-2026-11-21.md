# D6 真实模型盲测执行状态（2026-11-21）

授权：用户当日授权执行（模型：智谱 BigModel，glm-5.3，OpenAI 兼容协议 `https://open.bigmodel.cn/api/paas/v4`）。

## 环境（authz-eval 隔离双栈，不触主栈数据）

- baseline：28092（b819d1da 镜像）｜ candidate：28093（当前树镜像，authz 单元开启 + 墙钟 600s）
- 独立 MySQL（33316/33317）、license 迁移、模型 glm-5.3（双侧同配置，满足 compare-builds 的
  model/budget 一致性校验）
- python worker：**按当前树重建**（`aicodeaudit-python-analysis-worker:authz-eval`）——旧 l1c 镜像
  不识别 core 模式写法，会导致操作观察缺失、authz 单元为 0（已实证并修复）

## 打通链路所需的修复（均已双侧同改，保证公平对照）

1. 单元墙钟 120s 对推理模型不足 → `ai.audit.entry-patrol.unit-wall-seconds`（默认 120 不变，
   评测栈 600）。
2. glm-5.3 多轮后在 JSON 前后附自然语言 → `parse()` 增加首个括号平衡对象提取容错。
3. compose env relaxed binding：`AUDIT_AUTHORIZATIONOPERATIONUNITS_ENABLED`（连写形式）。
4. 项目唯一性 `(systemId, version)` → 每 case 唯一 version；同 case 3 runs 复用项目（扫描幂等 replay）。

## 校准实测（H01 python vulnerable，candidate 栈）

- 单 case-run：扫描 ~7min + 巡检 ~18min ≈ **25min**，~55k tokens/单元、8-14 次 LLM 调用/单元。
- 审计语义正确：六维 claims（IDENTITY/ACTION/OBJECT/TENANT/FIELD 均 VIOLATED、STATE UNKNOWN），
  2 个 findings 命中 H01 目标根因（未认证主体、对象级授权缺失），债务含 POLICY_SOURCE_REQUIRED
  （无政策包时的诚实未决，符合 §5.4 边界）。
- candidate 栈确认生成 `authz:` 单元（操作清单→逐操作授权单元链路闭合）。

## 全量执行（进行中）

- 编排器：`/tmp/authz-eval/run-all.py`（双栈并行、断点续跑、进度原子落盘
  `/tmp/authz-eval/runs/{base,cand}/progress.json`；单 case 失败记录后继续）。
- 规模：48 case × 3 runs × 2 builds = 288 次巡检 + 48 次扫描；按校准速率双栈并行预计 **约 2 天**、
  总 token 量级 ~4-5 千万（glm-5.3）。
- 完成后：`import-root-cause-run.py` 装配 → `score-benchmark-project.py` 评分（6 份报告）→
  `compare-builds.py` 聚合（§16.4 已登记：宏平均主指标、多数表决、Wilson 95%、未决留分母）。

## 诚实边界

- 本文件记录的是**执行状态**，不是评测成绩；在 288 次运行完成并经 compare-builds 聚合前，
  不存在任何召回/误报结论。
- 合成窗口的双轨占比见 `shadow-tracks-2026-11-21.md`（V2 100%/SCOPE 0，不代表生产分布）。
- 评测栈编排数据在采集机 /tmp/authz-eval/（易失）；聚合报告产出后应随本目录归档。
