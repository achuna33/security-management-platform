# Agent Python冻结源码跨文件依赖设计与实施

日期：2026-11-19，Asia/Shanghai。承接原权限与业务逻辑审计整改方案 P0—P5；本批只补齐一部分 Python 跨文件来源缺口，不代表各语言权限绕过、越权或业务逻辑漏洞检出能力已经验收。

## 1. 问题与结论

此前 worker-v4 的依赖图主要解释同文件 provider。实际服务中，handler、身份 provider、凭证解析和身份映射往往分散在不同模块；只有 handler 或一个函数片段，不能核对其返回主体来自哪里、是否被替换以及依赖的全局表。直接放宽 worker 图的同文件约束，也无法补出真实代码或证明运行时绑定。

本批采取独立、加法接线：

1. **保留 worker-v4 的原始事实和 external/dynamic 未决项**，不改 Schema，不把旧未决项伪装为已解析。
2. 服务端内置标准库 AST 解析器从冻结归档建立有限的“显式导入 → 函数声明 → 递归依赖”关系。
3. 将所需非空模块的**完整源码**纳入原来源义务，包含全局身份表、辅助函数和初始化声明；主审及新会话复核都必须实际收到代码。
4. 新 consumer9 保存完整派生关系，恢复时重新计算并比较；旧 consumer8 不增加新字段，继续使用原控制3。
5. 这些仅是声明与源码关系，不是 Python 实际模块选择、provider 对象身份、可信主体或政策证明。

真实框架反例验证了最后一点：相同冻结代码在测试侧设置 `dependency_overrides` 后，无效凭证可从 401/0SQL 变为 200/1SQL。**源码相同、导入关系相同，不意味着实际配置和安全行为相同。**该反例不被标为 Agent 检出的漏洞。

## 2. 改前影响面与实施边界

范围沿用总设计 §14 的已授权分批实施；本批开始时已输出只读分级分析。以下位置为本批实施后的定位锚点，不能倒推成修改前行号。

| 级别 | 位置证据 | 联动与处理 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | 新 consumer9；显式保留 consumer8，并将新字段接入规划和恢复 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:179` | 完整重算、逐模块来源/字节/坐标核验及 DECLARATION 义务；旧消费者不得携带新资格 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 模块解析版本加入当前 policyDigest |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:768` | 真实多文件制品、七类篡改及真实旧 consumer8 恢复 |
| 很可能，已落实 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:421` | H2 主审/复核不能只读 handler；逐模块核实际工具消息内容和摘要，保留全部来源义务 |
| 仅相关，不改合同 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/dependency_bindings.py:1` | 原同文件依赖语义继续保留，不将独立服务端结果写回 worker 图 |
| 需确认，未实施 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:1` | 真实部署配置、政策权威、独立标签与计费 live 仍需有效外部输入/授权 |

八层扫描结论：涉及调用及版本分发、scope JSON/恢复、来源义务/缓存、测试、文档与平行旧解释器；不改对外 API、数据库表、迁移、UI、i18n、生产配置或权限模型。不接入新的外部服务，不执行被审归档，不改提示词。

## 3. 数据与处理流程

```mermaid
flowchart LR
  A["冻结归档与 worker-v4 原事实"] --> B["consumer9：handler 锚点与有界文件目录"]
  B --> C["内置 AST 子进程：只解析，不导入项目"]
  C --> D["请求缺少的冻结模块"]
  D --> E["归档会话校目录及预算后读取"]
  E --> C
  C --> F["pythonModuleDependencyRecheck：声明链、完整模块锚点、未决项"]
  F --> G["来源核验与既有 DECLARATION 义务"]
  G --> H["主审 / 新会话复核实际送达回执"]
  F --> I["恢复：按历史 consumer 重算并比较"]
  H --> J["保留身份、配置、政策、执行效果未知"]
```

### 3.1 版本

| 对象 | 版本与解释 |
| --- | --- |
| worker facts/adapter | 仍 v4，旧 Schema/golden 不改 |
| 当前消费者 | `python-fastapi-sqlalchemy-source-consumer/9` |
| 新独立解析器 | `python-frozen-module-dependencies/1` |
| 新字段 | `pythonModuleDependencyRecheck`，与原 worker dependencyGraph 分开 |
| 控制分析 | 仍 `python-operation-control-ast/3`，不制造控制4 |
| 历史消费者 | consumer8/7/6 分别解释原控制3/2/1；旧5/4/1—3保持原义 |

### 3.2 有限支持域

- 显式 `from module import provider as alias`、`import module as alias` 与一层 `alias.provider`。
- 有静态包初始化文件的相对导入，有限重导出链；同文件中间 provider 可继续导向跨文件 provider。
- `Depends`/`Security` 默认参数、显式 `Annotated` 元数据，及显式模块别名的工厂调用；递归检查 provider 参数。
- 函数声明、参数、依赖表达式及导入链有 UTF-8 字节和 UTF-16 列锚点；模块来源覆盖完整非空文本，不只覆盖函数体。
- 空 `__init__.py` 可参与冻结导入路径，摘要进入 `frozenSourceDigests`；因无非空范围，不伪造一个可交付源码区间，保留相应原因。

同文件且未建立跨文件关系时，返回 `NO_IMPORTED_PROVIDER_RELATION`，不为原单文件样本额外制造完整模块义务；这**不等于完整证明没有跨文件或动态依赖**。

### 3.3 未决与拒绝边界

- 同名 `module.py`/package、缺失模块、namespace 包或导入根不明、导入/依赖循环、深度/预算超限。
- 星号导入、冲突/重绑定、动态 provider 表达式、不支持的依赖选项、provider 装饰器效果、项目内可见的 FastAPI 工厂遮蔽。
- 名称唯一性保守处理声明时求值的 defaults/annotations/decorators、类全局声明和推导式 walrus；推导式局部迭代变量不能误充模块重绑定。
- 运行时 override、导入钩子、monkey patch、真实 `sys.path`/工作目录/安装布局、任意初始化副作用、框架对象身份或异步调度，均不因 AST 声明匹配闭合。

跨文件结果保持 `PARTIAL` 和 `MODULE_INITIALIZATION_IMPORT_ROOT_OVERRIDE_AND_PROVIDER_IDENTITY_UNRESOLVED`。缺解释器、超时、解析或读取失败返回 `UNRESOLVED`，不产生成功来源资格，不删除已有操作候选或原 worker 债务。

## 4. 预算与安全边界

实现锚点：`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonModuleDependencies.java:10`；脚本为 `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_module_dependencies_ast.py:1`。

| 层 | 限制 |
| --- | --- |
| 归档目录 | 最多读取4097个源码路径；超过4096显式未决，不把截断目录当唯一模块映射依据 |
| Python目录 | 最多512个唯一规范路径、JSON 64KiB；禁止绝对路径、反斜杠、上级目录等 |
| 单轮来源集合 | 最多32文件、累计256KiB、单文件64KiB；空包初始化文件例外只允许零字节 |
| 追加读取 | 单次check最多16轮；仅接受目录内尚未提供的请求，不接受重复/无进展请求 |
| reader总预算 | 最多32个子进程、累计输入JSON 4MiB；同handler解析结果深拷贝缓存 |
| AST关系 | 累计20000节点、4096关系工作、导入及依赖深度8、最多64依赖记录 |
| 子进程 | 固定内置脚本、`python3 -I -S -B -X utf8`、stdin最多512KiB、输出最多256KiB；沿用公共runner超时及强制终止 |
| POSIX资源 | 脚本尝试CPU 2秒/地址空间512MiB；这是best effort，不是跨平台生产沙箱证明 |

归档读取仍复用原 reader 的64文件/8MiB/单2MiB和64MiB来源重查预算。多轮解析不是整个reader只需3秒的承诺；生产容量、作业截止、多节点隔离和超时在途行为仍需原门禁。

### 4.1 威胁与控制

| 风险 | 本批控制 | 仍不能推导 |
| --- | --- | --- |
| 源码诱导执行或伪造路径 | 只解析内置脚本stdin；只从冻结目录读取；不导入/运行项目 | 已完成完整OS级隔离 |
| 冒用别的 provider/删掉身份表 | 恢复完整重算派生JSON、逐模块范围/SHA核验，完整模块进入义务 | provider在真实部署必被调用 |
| 借旧 consumer 绕过新义务 | consumer9新字段必需；旧8携新字段拒绝；旧记录强升9缺字段拒绝 | 历史任务自动取得新能力 |
| “主审看过”冒充复核输入 | 六场H2分别校工具消息原文及摘要、新会话回执 | 脚本模型具有独立语义判断能力 |
| 链条膨胀/超限被当安全 | 有界目录/递归/进程/字节；触限未决，保留候选与债务 | 在任意恶意项目上已达到生产容量门禁 |

## 5. 验收与本批实测

验收以可重放的冻结字节、真实worker/框架/数据库通道和残余债务为准，测试数量不作为召回率或漏洞数。

| 层 | 实测结果 | 证据含义 |
| --- | --- | --- |
| Java8定向 | **1197 = 251扫描编排 + 946后端**，0失败/错误/跳过 | 包含模块reader9、planner33及H2选择68；不是全仓全量 |
| 当前v4追加 | **83 = 33planner + 9模块reader + 9写入AST + 32H2**，0失败/错误/跳过 | 与1197重叠，不相加；两次最终Java执行分别2194/2063份原输入及执行源摘要未变 |
| Python | Python3.14.0/3.9.6各**70**项：原53+模块17，全部通过 | AST及边界回归，不是独立漏洞标签 |
| 多文件制品 | 13组实际worker-v4，每组1路由/1操作；新增71文件双次重建逐字节一致 | 绝对/模块别名、相对/空包、重导出/递归、替换/装饰、歧义/缺失/循环/星号/重绑定 |
| 来源/恢复 | 13组consumer9均保留PARTIAL；所有非空moduleSources真实加入来源义务并恢复核验 | 原worker事实未被改成跨文件成功 |
| 篡改与旧资格 | 新字段缺失、删来源、改摘要、provider范围/名称、目录摘要、降级8七类拒绝；真实旧8按控制3恢复，强升9拒绝 | 历史语义不从当前版本借用 |
| Native/H2 | 递归、相对、空包、重导出、替换、装饰六场；每场12claims，分别8/8/7/8/7/7来源；主审和新会话复核实际收到完整模块，恢复无额外模型调用 | scripted模型；COMPLETED但OPEN，保留身份/政策债务，0 findings |
| 真实框架 | 8组源码场景+同源码外部override反例，9场54请求/38SQL，26个声明来源锚点与静态派生配对 | FastAPI0.121.1/SQLAlchemy2.0.44/httpx0.28.1/Starlette0.49.3；只运行受控生成器代码 |
| 历史观察/合同 | 原consumer8写入22/控制18/异常12/异步8，共60个观察投影逐项等价；四份原控制/写入脚本SHA未变；102份实际worker结果及20份golden经19相关Schema | 不重写旧manifest，不以Schema通过代替语义效果 |
| 实际子JVM | 模块解析1/控制3/控制2/控制1/写入1各正常、缺Python、受控超时，共15次；故障UNRESOLVED且无成功来源资格 | 最长约3.26秒；构建完成后独立执行，不是生产容量/隔离验证 |

最终封存位置见§8；与上述选择集重叠的测试不得相加。

过程失败记录保留：初始独立parser两项断言/锚点问题已修正；最早planner选择集因缺少类级fixture属性跳过，不计入验收；后续测试辅助代码将typed operation误转Map和来源数预期错误，修正后才运行最终1197。一次故障探针与Maven并发重编译碰撞导致ClassNotFound，不能计作解析器运行证据；最终探针应在构建完成后独立执行。

## 6. 复验材料与保存

- Java命令/环境/执行源ledger：`/tmp/authz-python-modules-final-invocation.json`、`/tmp/authz-python-modules-final-result.json`及对应java8.log/reports；当前v4追加使用独立fresh-final前缀和副本。
- Python：`/tmp/authz-python-modules-final-python314.log`、`/tmp/authz-python-modules-final-python39.log`。
- 生成与原输入：`/tmp/authz-python-modules-fixtures-r2`、`/tmp/authz-python-modules-fixtures-rebuilt`；Java派生输出仅写入每次新建的history-fixtures副本，未回写原输入。
- 框架与配对：`/tmp/authz-python-modules-framework-r2.json`、`/tmp/authz-python-modules-final-runtime-pairing.json`；来源一致而配置不同的反例独立标记，不混为静态证明。
- 字节/契约/旧观察：`/tmp/authz-python-modules-final-artifact-verification.json`。
- 改前保存：`/tmp/authz-python-module-previous-source-snapshot/index.json`逐项登记35份上一批仓库源码/文档，先匹配原SHA再复制；原manifest保留，不更新其哈希迎合当前源码。

最终manifest及二次核验另行记录。临时目录不等于受控长期归档；摘要复核不是签名供应链证明。执行源ledger递归包含eval语料，不可将其文件数或记录数当生产源码数、测试数或效果样本量。

## 7. 下一阶段设计与未完成项

### 7.1 优先补运行配置的有效输入，不再把声明关系当身份

下一纵切应区分代码中出现的配置、冻结部署材料及部署时真正生效的配置，明确import root、package安装布局、应用工厂、路由挂载、override注册与provider对象绑定。不能通过扫描到一个 `dependency_overrides` 赋值就认定已找到全部覆盖，也不能从缺少赋值推断没有override。

先在已有冻结材料内做只读影响分析和受控成对验证；如果要引入新的政策权威、配置API、外部运行证据、DDL、生产环境或计费live，必须单独确认。新信息不能逆向改写旧冻结任务。

### 7.2 主体—实例—政策与业务不变量继续独立建模

必须分别闭合主体真实性、连接与租户/对象实例、动作/字段政策、条件必经与检查—使用值版本，再逐步处理状态/金额/事务/幂等/竞态与外部副作用。完整模块代码只是信息输入，不是这些结论。

### 7.3 多语言与发布门禁不借用本批资格

Java、Go、JS/TS、PHP、C#继续各自的框架纵切；Python有限导入支持不能充当其他语言的覆盖证明。非claim/legacy/分片及跨执行器路径、独立人工标签/漏洞修复对、真实模型效果、生产权限/迁移/多节点/GC/回滚和受控归档仍按原设计验收。**原P0—P5保持未完成。**

## 8. 最终验证与封存索引

最终定向/当前v4命令、环境、执行源ledger及XML分别使用`/tmp/authz-python-modules-final-*`和`/tmp/authz-python-modules-fresh-final-*`。两次原输入与执行源摘要检查均无变更；包含大eval语料的执行源ledger不用于统计效果。

15个真实子JVM结果为`/tmp/authz-python-modules-final-runtime-faults.json`，成功日志为`/tmp/authz-python-modules-final-runtime-faults-r2.log`；首次并发重编译失败日志单独保留，不当作通过材料。框架源码摘要和静态来源锚点配对为`/tmp/authz-python-modules-final-runtime-pairing.json`，原观察/旧脚本与Schema验证为`/tmp/authz-python-modules-final-artifact-verification.json`。

最终清单：`/tmp/authz-python-modules-validation-manifest.json`；独立二次逐文件/ledger核验：`/tmp/authz-python-modules-manifest-verification.json`；生成和核验脚本：`/tmp/authz-python-modules-seal.py`。清单登记本批源码、文档、命令/输入/派生物、原35份仓库来源快照、原manifest及测试依赖版本证据。只在全部文件和最终执行ledger一致时生成验证记录；后续修改必须另建批次，不重写历史清单。

这些是本地可复验工程材料，不是签名长期归档、独立人工标注、真实模型召回或生产上线证明。总体目标仍按原P0—P5继续推进，不因本批封存标为完成。
