# 独立根因评测契约 v2

## 1. 定位与信任边界

`root_cause_eval.py`是离线材料校验、根因匹配与统计工具，不是自动业务语义oracle。源码、运行导出、外部独立裁决和真值分开提供；受测模型不能获得真值。v2不接收未发布的v1草稿，旧文件级评分和gold-diff命令不变。

没有外部裁决时，告警保持未知；没有外部安全范围裁决时，主审CLOSED也不能成为TN。模式和评审者身份是有摘要绑定的外部声明，不是密码学执行证明或独立性证明。源码回执重新核对实际归档片段，但不证明模型确实理解或遵从了该代码。

生产依赖仅Python标准库，无登录、网络或模型调用。所有源码归档是UTF-8、source-only；目前必须精确列出归档全部成员，不是任意含二进制依赖的仓库上传器。

## 2. 四类输入

### 真值：`root-cause-truth/2`

顶层必需：`schemaVersion`、`corpusId`、`cases`。case必需：

| 字段 | 含义 |
| --- | --- |
| `caseId`、`pairId`、`variant` | 唯一case、配对身份、`vulnerable`、`fixed`或合法对照`control`；仅真值端可见variant |
| `language`、`framework` | 明确语言与框架/版本或synthetic标记，不推定整个生态支持 |
| `artifactSha256`、`sources` | 原始ZIP SHA256；规范化相对路径→原始UTF-8文件SHA256 |
| `scopeRefs`、`dimensions`、`policyBasis` | 中性评测范围、六维子集、有来源且成对一致的政策身份 |
| `roots` | 漏洞版至少一个根因；修复版为空；每pair恰好两版且制品不同 |

root必需：`rootId`、`dimension`、`constraintId`、`scopeRefs`、`anchors`。anchor必需：`file`、`sourceSha256`、`role`、`range`。所有anchor均为必要证据，当前不支持替代证据组。role是非空的显式证据角色，匹配必须相同。

range必需：`startLine`、`startColumn`、`endLine`、`endColumnExclusive`，全部为正整数（拒bool）。坐标为1-based UTF-16半开区间；LF换行，CR占一个UTF-16单位，禁止落在代理对中间。与Java `SourceEvidenceBundle`一致，不是UTF-8字节列。全部真值位置须对实际制品有效，否则整个评测明确失败。

### 制品目录

目录内以`<artifactSha256>.zip`定位原始ZIP，不重新序列化后再核对摘要。拒绝软链接归档、非普通成员、加密、不支持压缩、重复/大小写别名、绝对路径、路径穿越、非NFC或含控制字符的路径。逐成员核对摘要和UTF-8，精确匹配sources。

限额：单输入JSON 16MiB；结构深度48、节点250000；单ZIP 32MiB、成员1000；单文件2MiB；一次评分累计解压64MiB；源码坐标缓存20000项、累计坐标处理64MiB。超限不截断后继续评分。生产任务更大时应分批或另行设计协议，不能私自取消限制。

回执校验另有20000项缓存与64MiB累计交付片段预算；耗尽后相关来源不能确认。根因锚点比较预估工作上限2000000，超过直接拒绝本次评分，不先截掉根因或告警再算分。

### 运行导出：`root-cause-runs/2`

顶层必需：`schemaVersion`、`evaluationMode`（`live`/`replay`/`mock`）、`producerId`、`configuration`、`cases`。

configuration严格包含七个SHA256：`modelFingerprint`、`promptDigest`、`skillDigest`、`toolsetDigest`、`runtimeDigest`、`policyDigest`、`budgetDigest`。导出方负责从实际生效配置生成，工具只能验证格式与材料绑定。不能用零摘要模板表示已执行。

case必需：`caseId`、`artifactSha256`、`runFingerprint`、`scopeBindings`、`assessments`。scopeBindings由平台/评测适配器提供，映射真实assessment scope→中性scopeRefs，不让模型自报此映射。assessments直接使用平台v2 DTO序列化，不重造简化DTO；同一scope只允许一个冻结版本。累计assessment和finding分别不超过10000。未执行case可不出现，仍保留在真值分母中。

claim ID唯一；维度/状态/引用类型严格核对。同findingKey同内容去重，冲突内容拒绝。可保留生产DTO其他字段，但这些字段不是自动语义证明。

### 外部裁决：`root-cause-adjudications/2`

顶层必需：`schemaVersion`、`reviewerId`、`independent:true`、`blindPacketSha256`、`judgments`、`caseJudgments`。独立声明和ID不同不能替代人员/流程独立性。

finding judgment必需：`caseId`、`findingKey`、`findingDigest`、`runFingerprint`、`artifactSha256`、`decision`、`basisRef`。decision为`CONFIRMED`、`REJECTED`或`UNRESOLVED`。只有CONFIRMED还须提供semantic：`dimension`、`constraintId`、`scopeRefs`、`anchors`；**禁止提供expected rootId**。REJECTED/UNRESOLVED不能附确认语义。

case judgment必需：`caseId`、`runFingerprint`、`artifactSha256`、`decision`（SAFE/UNRESOLVED）、`basisRef`、`coverage`。coverage项必需：`scopeRef`、`dimension`、`anchors`、`basisRef`，同scope×dimension不得重复。安全闭合须精确覆盖全部约定范围，并与实际claim的交付证据对应。

盲审包仅由runs产生，绑定整个runs摘要及配置；不读真值、不输出主审category/conclusion或源码metadata中的任意附加文本。其操作/边界锚点仍是受测方提供的定位线索，不能当作独立事实。审查者从实物源码和中性政策独立判断；必要的源码访问须通过单独的授权评测环境完成。

## 3. 判定与统计

- TP要求外部CONFIRMED、同维度VIOLATED claim、共同证据引用、真实送达片段，以及维度/约束/范围/全部必要角色位置匹配。单个assessment内必须有完整证明，不能拼接不相干claim。
- 送达片段SHA256从实际文件区间重算，receipt按Java的`sha256(evidenceId + "|" + deliveredSha256)`重算。不足保留`SOURCE_OR_CLAIM_UNVERIFIED`，不是FP。
- 确定性最大二分匹配保证一个finding最多一个TP、一个root最多一个TP。另一个成立但重复的finding记DUPLICATE；不按多根因拆分的泛化报告不能获得多个TP。
- 外部REJECTED才计FP；外部CONFIRMED但无金标匹配记ORACLE_CONFLICT/U_oracle，等待真值争议处理；未裁决或来源不足记U_findings。
- 未执行、未发现、未决或错误发现不能命中的根因仍计FN；不剔除预算耗尽case。
- 安全TN要求外部SAFE、全部主审scope有效CLOSED且无债务/发现、每维claim及来源完整。生产复核已选中时，还须AGREED及同身份、完整、无债务的独立assessment；只给AGREED字符串不算证明。NOT_APPLICABLE需理由。
- 条件精确率=`TP/(TP+FP+DUPLICATE)`；全量告警有效产出=`TP/全部去重告警`。未知和金标争议不从后者分母消失；前者只能称已裁决子集口径。
- 安全误报率、全量告警率、安全裁决覆盖分别报告；零分母为null。成对成功要求漏洞版全部目标根因命中且修复版取得独立TN。
- 语言/框架/variant按case分层；dimension/constraintId按根因和独立裁决语义分层，未知归UNCLASSIFIED，不重复相加制造样本数。
- cost只报告已导出的主审计数之和及未知数量；不含独立复核/重试总账，不当作计费金额或端到端延迟。没有字段不能填0。

### 3.1 对象授权操作范围（authorization-operation，2026-11-20 起）

- `OBJECT_AUTHORIZATION` 单元（`authz:` 前缀）的 case 按操作范围单独分桶：操作发现覆盖与人工清单差异、已识别操作执行率、证据充分率必须与根因召回分开报告。
- 授权操作范围的独立评分可以单列，但必须同时展示所属入口和项目的剩余未决范围；不得借助切分操作范围制造"全项目安全"。
- 服务端授权分析（`business-authorization-obligations/1`）的关系状态只是中间事实：SUPPORTED/REFUTED/UNRESOLVED 不进入 TP/FP 判定，判定仍以外部裁决与六维 claim 证据为准。
- 无政策包（`authorization-policy-pack/1` 缺失或 TEST 隔离）运行中的政策依赖 case 计入未决分母，不得因政策缺失直接计安全或计命中。

### 3.2 多次运行聚合与置信（预登记）

- 每个case多次独立运行：主指标为逐次运行宏平均（成对成功率只在同次运行内计算后平均）；次指标为多数表决，无多数（含 1-1-1 或与 FAILED 混合）记 `INCONSISTENT` 单独报告一致率，不并入主指标。
- `UNRESOLVED`、`FAILED`、`NOT_EXECUTED` 留在召回分母（同 §3 FN 规则）。
- 对多数表决后的案例级比例报告 Wilson 95% 区间；点估计达标但区间下界低于门槛时只能声明"样本集达到设计目标"，不得外推为生产检出率；对外声明前须扩充样本重跑。
- 双构建对比（基线构建 vs 改造构建）：同一夹具、同一真值、同一聚合规则；增益以两者之差报告并附区间，不得只报单侧绝对值。

## 4. 可复现离线命令

在`AICodeaudit`目录执行：

```bash
python3 eval/package-root-cause-corpus.py --out /tmp/authz-root-cause-corpus
python3 eval/score-benchmark-project.py \
  --root-cause-truth /tmp/authz-root-cause-corpus/truth.json \
  --root-cause-runs /tmp/authz-root-cause-corpus/runs.not-executed.json \
  --root-cause-artifacts /tmp/authz-root-cause-corpus/artifacts \
  --output /tmp/authz-root-cause-not-executed.json
python3 eval/score-benchmark-project.py \
  --root-cause-runs /path/to/actual-runs.json --blind-packet \
  --output /tmp/authz-root-cause-blind.json
python3 eval/score-benchmark-project.py \
  --root-cause-truth /path/to/truth.json \
  --root-cause-runs /path/to/actual-runs.json \
  --root-cause-reviews /path/to/external-adjudications.json \
  --root-cause-artifacts /path/to/artifacts \
  --output /tmp/authz-root-cause-reviewed.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s eval/tests -v
python3 eval/score-benchmark-project.py --selftest
```

首个模板的预期是48 FN、48 U_safe、0 TP、0 TN，不是模型成绩。生成器提供六语言各8对，共48对/96个case；仅为synthetic-contract/1，不含真实Spring/ORM/路由Adapter生产语义。R07/R08依赖明示Ledger原子契约，不证明真实数据库/外部系统具备该能力；真实并发、故障、恢复及各框架集成测试仍必需。Python有限向量执行和各语言编译不能替代live检出效果。

## 5. 真实平台导出消费

新增`import-root-cause-run.py`离线消费平台v2 assessment（也支持`assessment`外包装）、冻结`AuditRunContext`和同一原始ZIP。核对Java运行指纹涉及字段的规范JSON摘要，保留原context的evaluationMode；另要求操作者明确声明评测模式，**不会因为生产context写着production就把脚本provider当live**。

```bash
python3 eval/import-root-cause-run.py \
  --assessment /path/to/assessment.json --context /path/to/run-context.json \
  --artifact /path/to/source.zip --runtime-source /path/to/runtime-source.java \
  --scope-ref neutral-operation --mode mock --producer scripted-platform-export \
  --out /tmp/root-cause-import
```

输出`runs.json`、`blind-packet.json`、`import-manifest.json`及按内容摘要命名的原始ZIP。runtimeDigest绑定操作者提供的源码摘要；不声称验证了部署二进制或源码与执行的一致性。budgetDigest采用平台冻结的configDigest，当前其中包含整个ExecutionPolicy，并非仅token预算。输入全部明文离线，不处理密钥配置。

真实Java测试仅在显式设置`authz.rootCause.exportDir`时额外导出捕获的assessment、context及policy，原断言、生产调用和UNKNOWN结论不变。当前消费证明只验证实际DTO、运行身份、源码区间和回执兼容，不提供业务根因真值或live召回证据。

H10 合法对照使用 control/fixed 配对。两份制品都要求独立 SAFE 裁决及证据覆盖才计成对成功。模型运行的导入器按实际非空 authorizationContextDigest 计算运行指纹。
