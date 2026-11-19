# Agent Python 有界初始化事件关系设计与实施

日期：2026-11-19。承接原总方案§14持续实施授权及下一阶段N3。目标是把冻结源码内的模块导入及显式直接初始化调用顺序送达真实审计，不将装配声明或文件排序当作生效顺序；不是取得外部部署/政策权威。

## 1. 改前八层只读影响清单

| 层/级别 | 绝对位置（改前行号） | 关联与动作 |
| --- | --- | --- |
| 直接调用/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:115` | 当前只附装配候选；新增独立初始化重查，计划、来源义务及恢复三处一致 |
| 动态分发/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAstRunner.java:13` | 沿现有隔离runner按资源名调用新只读AST脚本；不执行上传模块，不改变runner及历史脚本 |
| 契约/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | 新consumer13接受新增派生关系；consumer12独立常量保留历史无初始化字段语义；worker facts5/wire不改 |
| 数据/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 新分析器版本进入policyDigest；冻结scope恢复重新计算全部事件/源摘要，不能删字段或借旧资格，无DDL |
| UI/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/frontend/src/components/entryPatrol/AuditPlanV2Panel.tsx:271` | 沿用候选关系/未决债务展示，不扩公共接口、权限或i18n合同 |
| 测试/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1043` | 增加初始化事件、全模块来源、恢复篡改及consumer12兼容核对 |
| 文档配置/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:208` | 同步N3实现域与残余；不暗改有效配置或添加漏洞倾向提示 |
| 平行实现/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:898` | 主审、新会话复核和恢复最终输入逐项核验；FLOW不能只消费新DTO而不交付源码 |

上述为原N3范围内内部行为；外部启动/政策权威、生产/计费live、历史身份迁移及API/DDL不纳入本批。改前4191份材料保存在`/tmp/authz-python-initialization-previous-source-snapshot/index.json`，原30460记录manifest另存，不覆盖旧fixture/脚本。

## 2. 不变量与实现域

1. 每个源码模块仅作为一个**显式IMPORT_MODULE假设根**，不是推断实际启动根；每假设独立模块状态、事件序号及调用激活身份。不同根的事件不得合并为一条运行路径。
2. 只遍历AST。有限显式本地import、模块缓存/循环、直接命名函数调用及其调用上下文形成有界事件；外部导入和框架调用均保留额外假设/未决，不宣称已执行或控制生效。
3. 条件/循环/动态调用/导入歧义、未解析绑定与限额不能静默跳过；输出前缀及原因，后续事件不冒充必经。Python包初始化、相对导入与from-import子模块优先级须按支持域核验；域外明确停止。
4. 函数定义与函数体执行区分；显式调用各有不同activation，不能把工厂两个调用合为单实例。装饰器/default/注解等定义时效应不当函数体忽略，也不据函数名推断可信主体。
5. 新关系携带实际冻结文件完整摘要/Module来源，进入原源码交付义务；恢复完整重算比较。旧consumer12及其他历史脚本保持原义，新版本进入policyDigest。
6. 顺序关系仍受列出的假设约束，不授予真实部署、框架实例、provider、主体、对象键、政策、提交或检出资格。原N3完整退出及N4—N7/P0/P5门禁继续。

## 3. 实施与验证

### 3.1 实际实现域

新增`python-source-initialization-events/1`，不修改旧装配/覆盖/控制/写入脚本或worker wire。每个冻结模块作为独立`IMPORT_MODULE_HYPOTHESIS`，不是把目录首文件或bootstrap命名当实际启动根。按模块进入/退出、导入请求/缓存、函数定义/调用、绑定/下标写入/返回记录带源码锚点的事件；每个假设独立模块缓存和调用activation。

- 显式本地绝对/相对import、包初始化先行、from-import已绑定名/子模块、循环中的partial cache均有界分析；命名空间包、同名module/package歧义、缺模块、循环未就绪属性、模块`__getattr__`、star import等显式未决。
- 顶层直调及受支持函数参数/定义时默认值有独立激活，工厂两次调用返回候选保留不同activation；全局/非局部写入、闭包、递归/超深调用、动态参数不猜测。调用候选身份**不是框架实例身份或有效provider证明**。
- 字典按键—值对顺序分析，不把全部键先于全部值；函数本地写入会屏蔽同名全局值，避免使用前赋值借用全局来源。async调用不执行函数体，装饰后函数不当原函数直接执行；定义时装饰器/注解及AnnAssign注解的求值模式/效果明确未决，不据其后的候选事件声称真实必经。
- 遇条件/循环/异常等不支持语句保留prefixOnly及原因，不凭词法后续位置生成已达事件；显式sys/importlib/builtins导入或运行态变更停在未知接缝。所有场景都保留外部调用正常返回、无隐藏绑定变更等假设，未处理的外部/框架副作用不能被抹去。
- 最多32文件、单64KiB/总256KiB源码、20000 AST节点、32768步、8层直接调用、每场景512/总4096事件、序列化事件131072字节，另沿runner的输入/输出/CPU/墙钟限制。触限保留原因；Java每实例32次子进程/8MiB输入预算。缓存绑定**全部实际源码摘要和handler**且返回独立副本，失败不永久缓存。

consumer13仅给新facts5规划添加`pythonInitializationRecheck`；consumer12显式保留discovery语义及其FLOW_DISCOVERY执行资格，consumer11及以下原义不变。新版本进入policyDigest，旧任务不得借新资格恢复。派生结构、根/事件/假设、版本、源摘要及完整Module来源在来源义务和冻结恢复中全量重算比较；修改或删除任一项不能通过当前资格。未冻结/不支持仍留债，不能因此把任务标safe。

主要代码：

- `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_initialization_ast.py:1`
- `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonInitialization.java:10`
- `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:119`
- `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544`

### 3.2 验证与证据边界

最终Java8广泛回归**1367=273 scan-orch+1094 backend**全部通过；包括44项Python规划/恢复、6项新初始化隔离runner及82项既有FLOW数据库场景。另兼容**135=7+128**全通过，与广泛重叠不相加。两次执行各3918份源码与3241份历史输入前后摘要未变，不把先前源码通过自动升级为最终证明。

两版解释器Python3.9和3.14各**150项**AST回归通过，其中新增17项初始化用例。五组受控临时模块在每个解释器中实际import：依赖先行、包/子模块、字典键值、循环缓存及循环缺属性错误；前四组事件标记顺序与投影相等，第五组真实ImportError对应前缀停止。这是解释器行为对照，不是业务授权/独立漏洞真值；**仅执行测试自建模块，不执行上传审计归档**。

新增6项Java隔离runner测试覆盖来源/锚点、目录/字节/编码/解析边界、缓存副本及其他模块改变失效、条件前缀；来源恢复测试覆盖删除关系/事件/源码、伪根/假设/版本，以及真实历史consumer12不带新字段恢复和强升13拒绝。实际Native/H2测试对最终主审、新会话复核的初始化关系与完整模块工具送达逐项核对，恢复不借旧资格；scripted模型和H2不代表真实模型或生产验收。

### 3.3 封存接续

历史291条scope观察经核对：21份新consumer13 scope仅在剥离新初始化字段/债务并投影回consumer12之后与原语义相等，**不是新旧scope逐字相等**；其他原观察保持相等。392份既有worker结果及20份golden通过20份Schema；967份既有重建文件字节相等，124份旧worker/parser/Schema相关来源未变。没有新worker生成或新的框架HTTP/SQL行为实验。

- 改前保全：`/tmp/authz-python-initialization-previous-source-snapshot/index.json`，4191份改前副本及上一manifest原副本。
- 最终广泛：`/tmp/authz-python-initialization-full-verified-invocation.json`、`/tmp/authz-python-initialization-full-verified-result.json`及同前缀日志/JUnit XML/fixture副本；38组输入含单独复制的真实consumer12旧结果。
- Python：`/tmp/authz-python-initialization-python39-all-verified.log`、`/tmp/authz-python-initialization-python314-all-verified.log`。
- **运行结束后**历史复核：`/tmp/authz-python-initialization-postrun-artifact-verification.json`。较早`final-artifact-verification`生成时Maven尚未结束，仅作中间过程，不授予最终资格。
- 兼容：`/tmp/authz-python-initialization-compat-verified-result.json`，135项通过；不含上批既有FPR断言失败，未声称该失败消失。
- 新封存及二次重读：`/tmp/authz-python-initialization-validation-manifest.json`、`/tmp/authz-python-initialization-manifest-verification.json`，由新`/tmp/authz-python-initialization-seal.py`核对；不得改写上一批30460条封存记录。本机临时证据不等于已交付长期归档或生产制品。

过程保留：focused 50项、前两次广泛1367项通过；只读复查另发现consumer12的FLOW_DISCOVERY执行资格列表漏项，补齐并增加真实旧scope执行资格断言后重跑广泛，再明确注解求值未决边界并执行上述最终回归。没有因旧scope恢复通过而忽略执行分发检查，也未将这些重叠执行相加为更多独立证据。

## 4. 残余与继续开发顺序

1. **N3不是完整完成。** 实际启动根、__main__模式、环境/导入钩子、外部模块/框架副作用、条件/动态/工厂完整效果均未证明。当前只是有明确假设的初始化事件关系，不以假设根自动签发真实部署权威，也不把候选receiver变成同实例证明。
2. 下一接缝须把初始化候选事件按同一根/activation连接装配与override状态，分别调查注册前后、不同app/工厂调用、检查和操作实际provider，不合并不同假设或把正常返回假设当运行witness；条件/延后副作用保留债务。
3. N4/N5继续可信主体建立及失败出口、使用时定义、连接/资源/对象键/租户及权威政策与必经性；N6/N7继续跨入口状态/数值/幂等/原子性及各语言实际纵切。legacy持久化/结果身份与所有执行器来源残余未被本批消除。
4. P0独立基准、已知正例分母、分语言/类别真实TP/FP/FN与盲测，P5多节点/恢复/成本/生产发布门禁继续；既有FPR断言失败未修复或改口径。本批没有新worker生成、框架HTTP/SQL、付费live或生产运行，不以测试总数宣称召回提升或P0—P5完成。
