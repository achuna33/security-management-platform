# Python 身份依赖与拒绝路径接线设计

日期：2026-11-19。状态：本批依赖/退出来源纵切已实现；§7单列实测与残余缺口，不表示身份可信/授权效果或P0—P5整体完成。沿总设计§14已授权范围推进，不新增平台权限、政策批准方、迁移或live计费。

## 1. 本批要解决的问题

上一批仅打通查询值到参数及默认值Depends的有限来源。实际项目的Annotated/Security、依赖套依赖，以及provider返回/拒绝路径尚未结构化。完整别名链仍不能回答执行者如何建立、异常是否阻断实际查询，更不能替代对象权限。此次在同一生产纵切上连接查询读取、依赖注册、provider形参与返回/raise源码，并用受控框架真实执行有效凭证、错误凭证、scope不足和跨对象请求。

不把函数名、Depends/Security声明、scope字符串、出现raise或返回用户对象当作安全证明。生产仅发布带来源的依赖与返回/拒绝**候选**；真实框架执行是测试样本行为，不能直接成为任意被审源码的执行证明。

## 2. 改前八层影响清单

| 层／分级 | 位置证据 | 联动处理 |
| --- | --- | --- |
| 代码引用／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:235` | 参数默认值与annotation统一解析，Session类型解包，查询值与依赖根逐一连接；未知不删操作。 |
| 动态注册／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/server.py:221` | capabilities与CLI同源发布新版本；override、注册变更仍保留运行未决。 |
| 契约／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/PythonAuthorizationFacts.java:30` | facts/adapter3新增操作级依赖图；保持v1/v2 Schema、goldens和旧冻结语义。 |
| 消费／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:113` | 严格源范围/引用、参数到根投影和provider/子依赖、退出及guard来源；新增sources进入原主审/复核义务。 |
| 数据及恢复／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 新consumer/子契约进入policyDigest，恢复重算派生摘要；无DDL，不升级旧观察。 |
| UI及i18n／仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditClaimSourceRequirements.java:82` | 复用来源、债务及assessment展示；无新页面/字段API，核对目标数量及包含去重。 |
| 测试／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:24` | 新worker真实制品、冻结、篡改、主审/独立复核/H2恢复；旧版本副本单独回归。 |
| 文档配置／必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/README.md:9` | 支持域/未决/版本/真实复现命令同步；安装框架仅使用现有隔离环境。 |
| 平行实现／很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/patrol/AuditUnitSchedulingPolicyTest.java:56` | 新consumer调度及历史身份并存；Java/Go/Node/PHP/C#不能借用Python关系证明。 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent多语言授权与业务逻辑审计剩余整改实施方案-2026-11-18.md:403` | 真实业务政策权威、生产运行配置、live预算和生产门禁仍待确认，原P0—P5退出条件不缩减。 |

## 3. 契约与算法

1. 新输出`python-fastapi-sqlalchemy-facts/3`、adapter3；操作新增严格`python-dependency-bindings/1`图。v1/v2字段、consumer身份及来源目标含义保留。
2. 识别明确导入的Depends/Security默认值及typing/typing_extensions.Annotated的依赖元数据，保留annotation、类型、注册call、导入、provider表达式和选项源码；不将声明的scope翻译为已执行权限。
3. 每个handler依赖参数作为根；同文件唯一provider中的依赖参数成为子节点。查询valueOrigin的终点参数与根按参数来源绑定，不靠名称碰撞连接。
4. provider仅在无装饰器、有限普通语句/if结构内输出return/raise及包含它的if BODY/ELSE、test来源。循环、try、yield、嵌套执行和动态形态明确未决，保留完整provider来源；不输出“必经”“凭证可信”“所有路径拒绝”等推论。
5. 外部/动态provider、隐式Depends、重复或冲突元数据、循环/深度及数量超限均有明确债务。有限图前缀只能标PARTIAL/UNRESOLVED，不假装完整。来源未知仍保留实际SQLAlchemy操作。
6. 限额：每图64节点/64根、依赖深8、每provider32退出/guard深8，选项8；新来源引用按实际出现次数计入原10万累计限额，解析工作及坐标仍服从原全局预算。超限不执行被审源码。

实现细化：全图退出128、每provider导入32。超图规模/不支持Unicode依赖名整图显式未决，仍保留操作；全局工作/引用硬预算耗尽可不再产出操作，但必须保留明确债务，不能据缺少操作认为完整安全覆盖。错误选项不生成合法选项标签冒充有效配置，完整call来源仍送审。

## 4. 消费与恢复验收

服务端独立核冻结SHA、UTF-8字节/UTF-16坐标、同文件/owner嵌套、根/子引用、退出与guard嵌套、查询参数与根的dependency/provider投影，以及完整派生摘要。它不是独立Python AST/控制流或provider实际执行证明。新来源全部进入原证据义务；恢复后拒绝缺根、改接provider、无出处退出、错guard、伪造信任标签和旧版本降级。旧v1/v2不静默补新图。

## 5. 实际效果验证设计

- 真实worker→CLI/HTTP→生产mapper→冻结ZIP→FLOW→工具交付→独立复核→H2恢复，不能只做DTO或Map断言。
- 受控FastAPI/SQLAlchemy样本：有效/无效凭证、显式scope检查/仅声明scope的配对、对象限制前后、OR、依赖override、子依赖拒绝后零SQL；provider返回错误主体与正确主体的差异不可被字段名掩盖。
- 成对场景以实际HTTP与SQL结果为行为oracle；不送基准标签/预期漏洞到Agent。scripted provider只验证接缝，不当live检出分数。
- 复制上一批全部fixture属性目录到新根后回归；旧输入/manifest不回写。新制品双次字节复现，记录命令、日志、失败、Schema和残余缺口。

## 6. 不变的剩余退出条件

独立Python语义、外部/跨文件与运行配置、可信主体/租户、实际对象/键与写入权限、业务状态/数值/事务/幂等/竞态、其余执行路径和语言、独立人员/live效果及生产门禁仍须完成。新增图或更多合成样本不是P0—P5总完成。

## 7. 实现、实际运行与完成边界

### 7.1 接缝与版本

| 实现证据 | 职责与限制 |
| --- | --- |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/dependency_bindings.py:39` | 明确导入的默认/Annotated Depends与Security、关键字provider和子依赖接线；未知选项/冲突/外部/循环/超限有据未决。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/dependency_bindings.py:98` | provider完整来源、明确导入引用与有限return/raise/if候选；复杂try/yield/装饰器不发布伪控制证明。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDependencyBindings.java:17` | 严格键/枚举/引用/限额、来源回读、owner/子依赖/退出与guard嵌套和查询终点参数投影；不独立重解析Python控制。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:116` | 新来源全部进入既有主审/独立复核义务及恢复；v1/v2/v3分别保留consumer1/2/3身份。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/contracts/worker-v1/schema/python-dependency-bindings-v1.schema.json:1` | 新严格依赖图Schema；facts3另新增Schema和真实golden，旧v1/v2原义不改。 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/verify-python-dependency-framework.py:10` | 仓库受控样本的真实HTTP/依赖/SELECT行为；从不执行任意被审计源码。 |

版本：facts/adapter3、`python-dependency-bindings/1`、consumer3、`python-dependency-source-recheck/1`；旧`python-value-origins/1`与来源recheck1沿用。新版本进入policyDigest。派生状态固定`SOURCE_REFERENCES_AND_QUERY_PARAMETER_JOINS_RECHECKED_DEPENDENCY_EXECUTION_WORKER_REPORTED`，明确非独立Python控制、可信主体/政策或运行证明。

网页检索未获得可用回执，**本批框架依据是本地已安装FastAPI0.121.1的函数签名与源码，以及固定版本实际运行**，不是假称已验证最新在线文档。运行环境沿用隔离venv，不把测试依赖加入生产。

### 7.2 最终验证，不重复累加历史执行

| 层次 | 最终实测 | 证明范围及不足 |
| --- | --- | --- |
| worker | Python72运行/71通过/1既有跳过，实际HTTP/CLI核base、chain、annotated-security同源 | 真实生产、32退出/全局引用等预算、源码坐标；不是独立语义oracle |
| 新来源制品 | 30组均保留实际操作并经mapper/冻结/来源义务/恢复；15候选图、13PARTIAL、2UNRESOLVED | 不是15个可信身份或授权成立；Unicode名字、图超限各1整图未决 |
| Java8定向 | **1113 = scan-orch250 + backend863**，0失败/错误/跳过；16项Python planner、45项H2选择集 | 新17组改接/篡改/降级反例及全局重复引用预算被拒；不代表独立拒绝所有自洽Python语义错绑 |
| 新Native/H2 | annotated-security、scope-ignored、swallowed-token-rejection各12 claims/12来源；主审与新会话复核实际输入含依赖图/来源/未决；最终OPEN/EVIDENCE_GAP、0 findings；恢复无新增调用 | 主审/复核为scripted provider；不是live检出成绩，也不能从SATISFIED抹掉PY_AUTHZ债务 |
| 当前v3原场景兼容 | 另用当前worker重建原14场景及26来源变体，执行16项planner与9项H2，共25项通过 | 与历史v1/v2副本兼容分开，不把重复执行累加到1113 |
| 实际框架 | 17组、119次真实HTTP请求；FastAPI0.121.1/SQLAlchemy2.0.44/httpx0.28.1/Starlette0.49.3 | 有效/无效/缺失凭证、显式/未执行scope检查、实际对象结果、错误/常量返回主体、吞异常和override；测试政策和合成身份不是生产认证或独立人工标签 |
| 其他兼容 | Java17隔离211、Node完整suite、Go模型契约16、UI兼容7通过 | Java17沿既有heartbeat排除；不是Go全套、前端build/lint或部署证明 |
| Schema/重建/历史 | 17相关Schema、165实际结果、19 goldens、29协议反例；30组三类文件共90双次字节一致；**1345份历史原输入摘要不变** | 所有会写制品的历史测试均使用新副本，旧manifest不改写；Schema不证明身份/政策/执行效果 |

### 7.3 实际行为差异与首失败

- 有效alpha主体只读取owned；错误/缺失凭证在原provider拒绝后0条SQL，readless主体被实际scope代码拒绝也0条SQL。
- scope-ignored和Annotated Depends未传scope的样本允许readless请求，尽管代码存在相同主体结构或Security声明；声明scopes不等于实施了检查。
- swallowed-token-rejection通过try/except将错误凭证变为alpha，继续执行SELECT。生产图诚实标provider控制未决，并送达完整源码，而非把任一raise当作必然拒绝。
- provider-substitution将alpha映射为beta，constant-return忽略原主体；两者真实对象返回不同，不能仅凭路径字段或provider名字信任主体。
- object-or在请求foreign时实际first()返回owned，不是最初假定的foreign；验证断言按真实SQL行为修正并记录，不能挑选一个返回值来美化结论。override测试直接替换provider及其子依赖，演示冻结运行配置缺失的影响，不作为攻击者可修改生产配置的证据。

首失败保留：生成器一处括号语法错误；旧动态依赖债务在新图中的命名兼容遗漏（保留旧reason同时新增精确原因）；H2旧来源数量8未覆盖新增来源12，以及缺图反例在进入validator前重算派生导致NPE；框架OR/first()预期与真实行选择不同。修正后重新生成/执行；最初27/28组scratch不混作最终30组，也不累加中间测试数。

### 7.4 可复现索引与残余缺口

最终命令/环境：`/tmp/authz-python-dependency-java8-invocation-complete.json`，当前v3追加兼容命令`/tmp/authz-python-dependency-fresh-v3-invocation.json`。新制品`/tmp/authz-python-dependency-fixtures-accepted`，重建`/tmp/authz-python-dependency-fixtures-verified`，历史测试副本`/tmp/authz-python-dependency-history-fixtures`。日志、框架/Schema/重建回执均为`/tmp/authz-python-dependency-*`；不可变验证索引`/tmp/authz-python-dependency-validation-manifest.json`，临时目录仍须受控归档。

身份图目前是**来源接线与有限退出候选交付**，并非独立Python返回值/失败必经或可信主体证明。外部/跨文件依赖、全局身份存储与撤销/过期、真实配置、JWT/会话真实性、对象/动作/租户键及写入约束仍须进一步证据。状态/数值/事务/竞态/幂等、非claim/legacy/Pi/shards、其他语言的独立纵切、独立人员/live效果及生产门禁保持原范围。不得因新增30组样本、119次请求或来源图完整而宣布A包或P0—P5总体完成。
