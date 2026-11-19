# Python 依赖到对象查询来源整改设计

设计启动日期：2026-11-18；最终回归：2026-11-19凌晨（Asia/Shanghai，跨零点完成，文件名沿用启动日期）。状态：本批设计及有限来源纵切已落地；§7单列实测及剩余缺口，不以设计内容充当交付，也不表示整体整改完成。

## 1. 问题与边界

当前 Python 适配器能提供 FastAPI 默认值 `Depends` 参数、同文件 provider 和 SQLAlchemy 谓词来源，但是只处理谓词直接读取参数。`actor = user; owner = actor.id; where(owner_id == owner)` 失去参数及 provider 关联，复核即使收到完整函数，也不能消费结构化的逐跳来源。

整改不能把“链条连上”升级为身份建立或对象授权证明。分清四层：

1. 依赖注册与参数接线候选；
2. 参数、局部名字及查询表达式的源码来源候选；
3. 运行时主体建立、依赖覆盖、失败分支及控制效果；
4. 实际对象实例、所属关系、动作和业务政策。

本批只交付第 2 层及其进入现有 Agent 的完整证据链，第 1 层沿用已实现范围；第 3、4 层始终未决。不得据此提高安全闭合率、宣称漏洞召回提升或自动发布发现。

## 2. 改动前八层影响分析

这是已授权总设计 §14 范围内的语言纵切，不新增运行模式、数据库或平台权限。

| 层与级别 | 位置证据 | 联动与处理 |
| --- | --- | --- |
| 代码引用／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:284` | 同次 AST 建立有限别名链，替换直接参数查找；每个比较值都输出来源或明确缺口。 |
| 动态引用／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/server.py:221` | capabilities 发布新版本，HTTP、CLI 不得异义。 |
| 契约／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/PythonAuthorizationFacts.java:58` | 新来源结构采用 facts/adapter v2；v1 Schema 和 golden 保留。 |
| 消费／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:108` | 冻结来源重查、恢复验证及逐跳 source obligations；v1 使用旧 consumer 身份。 |
| 数据与缓存／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | consumer 版本已进入 policyDigest；新版本使新执行身份变化，旧冻结观察不原地升级；无 DDL。 |
| UI／仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditClaimSourceRequirements.java:82` | 沿现有来源及债务展示，不增接口、页面、i18n；核对通用目标上限。 |
| 测试／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:24` | 新真实 worker 制品经过 mapper、冻结 ZIP、FLOW、工具、复核和恢复；增加错接来源等反例。 |
| 文档配置／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/README.md:9` | 更新支持域、版本、证据层次及复现命令；本批不启用生产计费调用。 |
| 平行实现／很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/patrol/AuditUnitSchedulingPolicyTest.java:56` | 调度新 consumer 识别；Java、Node、Go、PHP、C# 不借用 Python 来源证明。 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计能力整改设计方案-2026-11-17.md:656` | 真实政策权威方、live 模型预算、部署迁移和生产运行配置仍须另行确认；不在本批执行。 |

## 3. 新契约与来源算法

- 新生产输出 `python-fastapi-sqlalchemy-facts/2`、`python-fastapi-sqlalchemy/2`；v1 原义不变。
- 每个 `valueUses` 增加必需的 `valueOrigin`，子契约 `python-value-origins/1`。
- 成功范围：普通参数的 Name/Attribute 路径，以及最多 16 跳、顶层、单目标、单次写入的普通赋值别名。保留每跳赋值、左值、右值和最终参数来源；字段路径按读取顺序组合。
- 来源关系以查询表达式实际构建位置为时间锚点，不以晚于查询构建的 execute 调用为锚点。每一跳定义必须在被读取前；后定义、循环、分支内定义、重写、解构、调用/下标返回值等不猜测。
- 未支持表达式、非参数根、参数重写、别名重写、深度超限均输出 `UNRESOLVED`、明确 reason 和空链；原 SQLAlchemy 操作继续交付，不用“来源未知”过滤掉入口。
- 始终标明 `WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF`。AST 生产与服务端来源重查是两个不同层级，不能称为服务端独立 Python 词法/控制流证明。
- 工作预算沿用现有 200 万 AST 工作量、64 MiB 坐标工作量、10 万来源引用；新增逐跳引用计入总预算，不能通过缓存重复链规避限额。

## 4. 消费、工具和恢复

1. 严格区分 v1、v2 的键集合和 adapter，不允许降级版本保留新字段。
2. 重查每个新来源的冻结文件摘要、UTF-8 字节和 UTF-16 坐标；验证链顺序、handler 嵌套、定义早于使用、无环、终点参数及组合路径。
3. 全部中间赋值和左右值作为主审与复核的来源义务。只把 Map 传到上下文、不产生来源目标，不算完成。
4. 观察序列化后仍以相同 consumer 重新验证；缺来源、错绑、重复键、非法数字、超限不得获得 RESOLVED 回执。
5. 旧 v1 制品仍按 consumer/1 生成观察并恢复，不静默补成 v2；新 consumer 进入新任务的 policyDigest。
6. PY_AUTHZ 运行时、主体、租户、政策和控制效果债务保留 OPEN；不能由 scripted SATISFIED 清除。

## 5. 验收及不可混淆的指标

- 真实 worker：直接参数、1/多跳、字段组合、query 局部变量、参数及别名重写、前后顺序、分支、解构、调用、下标、Unicode/CRLF、深度/预算。
- 真实框架：仅执行仓库受控 fixture；相同来源链下比较 owner 条件是否约束实际 SQL 结果，以及替换依赖是否改变运行身份。fixture 身份不是生产认证证明。
- 后台：真实 mapper → 冻结 ZIP → 来源消费 → Agent 工具 → 独立复核 → H2 恢复；对抗源摘要、范围、链路重排、路径改接及版本降级。
- 所有历史制品复制到本批独立目录后回归，原输入摘要不变。新制品重复生成必须字节一致。
- 分开报告链路生产/交付成功数、明确未决数、框架行为断言和模型语义 TP/FN/FP。未跑 live 模型或没有独立标签时，召回率写“未测”，不能用通过的结构测试代替。

## 6. 后续顺序

1. `Annotated` / `Security`、跨文件依赖和 provider 返回/拒绝分支，先核对实际框架版本、运行配置及接线再扩展。
2. 将身份建立、授权决策、查询对象、写入目标及失败控制效果连接；不以注解/函数名或出现 owner 字段直接判定。
3. 真实业务不变量、批量/父子对象、状态流转、幂等/并发；每类均有漏洞/修复/困难负例与独立判定。
4. PHP、C# 等框架纵切、非 claim/legacy/Pi 执行路径、独立效果评估与生产门禁继续按总方案执行；本批不是 P0—P5 整体完成。

## 7. 实现与实际验证

### 7.1 生产与消费接缝

| 实现位置 | 实际职责与边界 |
| --- | --- |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/value_origins.py:23` | 同次AST的有限单写别名来源；例外绑定/函数名重绑、动态作用域等不保留伪参数来源。未重做主体认证。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:284` | 将实际查询叶与来源接线、逐跳引用计入总预算；来源未决不删除SQLAlchemy操作。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonValueOrigins.java:13` | 冻结来源重查与有限路径/赋值文本、时序/组合检查；不是独立Python作用域或到达定义分析。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:113` | v1/v2分开消费、全链来源义务与恢复重算；完整函数包含中间来源时复用同一目标。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/contracts/worker-v1/schema/python-fastapi-sqlalchemy-facts-v2.schema.json:1` | 新增严格Schema和实际golden；v1不改义。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/verify-python-value-origin-framework.py:10` | 只执行仓库受控fixture，验证真实依赖与SELECT效果；不执行任意被审计代码。 |

服务端派生状态固定为`SOURCE_PATH_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED`，附明确“非独立作用域/堆值/身份/政策/执行证明”边界。15组反例覆盖路径改接、终点/链改写、来源篡改、派生缺失与降级；**不是所有自洽Python作用域错绑均已拒绝**。provider返回真实性、运行时override、对象归属及控制效果仍为补证目标。

### 7.2 最终验证，不重复累加历史

| 层次 | 本批最终结果 | 能证明什么／不能证明什么 |
| --- | --- | --- |
| Python worker | 62运行／61通过／1既有跳过；base与chain真实HTTP/CLI同源 | 实际生产与预算、Unicode/CRLF、16/17跳及明确未决；非独立语义oracle |
| 真实新制品 | 26操作均交付并恢复；末项值13有限来源候选／13未决；全部102个值使用中37个有限来源／65未决 | 未决含表根等非参数读取；不能把这些数量转成漏报或授权成功数 |
| Java8定向 | 1106 = scan-orch249 + backend857，0失败/错误/跳过 | 包含42个H2场景；不是后端所有测试 |
| 当前v2原场景兼容 | 另用当前worker重建原14场景，执行13项planner及5项Native/H2，共18项通过 | 与历史v1副本分开验证；是追加兼容执行，不叠加成1124个独立测试 |
| Native/H2新增 | chain、after-query各12 claims／8来源；主审和新会话复核均收到实际来源状态；OPEN/EVIDENCE_GAP／0 findings；恢复不新增调用 | 真实工具、持久化和恢复；scripted provider，不是live判断或召回 |
| 框架实际执行 | 10场通过；受控身份、实际SELECT、owner条件前后、OR、依赖override、拒绝后0 SQL | FastAPI0.121.1／SQLAlchemy2.0.44／httpx0.28.1／Starlette0.49.3的受控样本；非生产身份、并发写入或独立人工标签 |
| 其他兼容 | Java17隔离211、Node完整suite、Go模型契约15、UI兼容7通过 | Java17沿既有heartbeat排除；无前端build/lint或生产部署结论 |
| 协议及可复现 | 15 Schema／95实际结果／18 goldens／22协议反例；26组三类文件共78双次字节一致；1185份历史原输入摘要不变 | 历史测试只操作本批副本，旧manifest不覆盖；Schema不证明绑定/政策语义 |

首失败日志保留为`/tmp/authz-python-origins-java8-first-failure.log`：H2测试夹具只识别v1，来源去重断言误要求每跳独立目标，unknown反例在送入validator之前被DTO转换拒绝。修正测试接缝与断言后最终重跑通过，不将这些首失败当生产检出效果。

最终命令与环境：`/tmp/authz-python-origins-java8-invocation-complete.json`。不可变验证索引：`/tmp/authz-python-origins-validation-manifest.json`。制品：`/tmp/authz-python-origins-fixtures-accepted`；重建：`/tmp/authz-python-origins-fixtures-verified`；历史专用副本：`/tmp/authz-python-origins-history-fixtures`。日志与Schema/框架/重建回执均为`/tmp/authz-python-origins-*`。临时目录尚须受控归档，live语义检出率、独立人员标签和生产门禁均未验收。
