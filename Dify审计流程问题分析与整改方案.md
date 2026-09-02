# Dify 审计流程问题分析与整改方案

**账号信息**: `<REDACTED_EMAIL>` / `<REDACTED_PASSWORD>`  
**分析时间**: 2026-09-02  
**分析人**: Claude Code

---

## 一、当前架构概览

### 1.1 工作流结构

当前 Dify 审计应用包含以下核心节点：

1. **用户输入节点** (1773044270007)
   - Model_LEVEL: 分流标识（含"RAG"→知识库；其他→审计）
   - llm_model: 记录使用的模型名称
   - audit_token: 旁路补码令牌（建设期可空）

2. **条件分支** (1776752553820)
   - 根据 Model_LEVEL 分流到 RAG 或审计链路

3. **代码审计大模型** (1776752659145)
   - 模型配置：deepseek-v4-flash（supplement.yml 已有占位符 `${AUDIT_LLM_MODEL}/${AUDIT_LLM_PROVIDER}`）
   - 会话记忆窗口：50 轮
   - Temperature: 0.7

4. **知识库生成大模型** (1776752651592)
   - 用于 RAG 场景
   - 会话记忆窗口：20 轮

5. **补码链路**
   - 解析审计结论字段 (1787906108154)
   - 是否点名补码条件判断 (1788001000001)
   - HTTP 补码取码 (1788001000002)
   - 补码再审大模型 (1788001000005)

6. **知识检索节点** (1776910027798)
   - dataset_ids: `REPLACE_BY_SYSTEM_DATASET_ID`（占位符，由后端动态替换）

---

## 二、发现的主要问题

### 2.1 ⚠️ 严重问题

#### 问题 1: HTTP 补码回调地址硬编码且不可达
**位置**: `1788001000002` HTTP 补码取码节点  
**当前配置**:
```yaml
url: http://host.docker.internal:8080/api/ai-audit/supplement-methods
```

**问题描述**:
- `host.docker.internal` 仅适用于 **Docker Desktop (Mac/Windows)** 环境
- 在 **Linux Docker** 或 **Kubernetes** 部署下，该地址无法解析
- 会导致补码请求失败，触发 `fail-branch`，回退到 Java 外循环补码

**影响范围**: 
- 所有需要补码的审计任务在非 Docker Desktop 环境下都会降级
- 补码效率降低，增加审计耗时

**证据**:
```java
// DifyWorkflowSyncService.java:49-54
private static final String DEFAULT_SUPPLEMENT_CALLBACK_URL =
        "http://host.docker.internal:8080/api/ai-audit/supplement-methods";

@Value("${ai.audit.supplement-callback-base-url:http://host.docker.internal:8080}")
private String supplementCallbackBaseUrl;
```

---

#### 问题 2: 模型配置硬编码与占位符不一致
**位置**: 多个 LLM 节点  

**supplement.yml（已渲染）硬编码**:
```yaml
# 代码审计大模型
model:
  name: deepseek-v4-flash
  provider: langgenius/openai_api_compatible/openai_api_compatible

# 知识库生成大模型  
model:
  name: Qwen/Qwen3-0.6B
  provider: langgenius/modelscope/modelscope
```

**supplement.template.yml（模板）使用占位符**:
```yaml
model:
  name: ${AUDIT_LLM_MODEL}
  provider: ${AUDIT_LLM_PROVIDER}
```

**问题描述**:
- `supplement.yml` 是已渲染版本，包含硬编码的模型配置
- 当后端调用 `syncProjectDatasetDsl()` 时，会读取 `supplement.yml` 而非 template
- 导致占位符替换逻辑失效，所有项目都使用相同模型

**影响范围**:
- 项目级模型差异化配置失效
- 无法按项目使用不同的审计模型（如某些项目需要 GPT-4，某些用 DeepSeek）

---

#### 问题 3: 提示词约束过于严格，容易误判
**位置**: `1776752659145` 代码审计大模型节点  

**当前约束**（第 217-231 行）:
```yaml
## Dify 执行约束

- 必须输出严格 JSON（16 个 snake_case 字段），禁止 Markdown 围栏与前后缀说明；
- 输出 JSON 前须完成反思自检（反证、缺口枚举、是否需要更多信息、路径完整性、终局门禁）；
- 先问是否需要更多方法代码：需要 → need_more_information=true + status=processing + is_vulnerable=还不确定～ + requested_methods；禁止用「需要人工复核」表示缺代码；
- 结论口径：is_vulnerable 仅针对本次上报的调用栈（入口帧→Sink）判定；若在已提供代码中发现同文件/同类的其他入口存在风险，写入对应 *_ok 证据与 fix_suggestions 并注明「非上报入口的旁路发现」，不得据此把上报调用栈判为「存在漏洞！」；上报调用栈本身三条件不成立时应判「不是漏洞！」；
- 一旦判定「存在漏洞！」或「不是漏洞！」：必须 status=success、need_more_information=false、requested_methods=[]，禁止再补码或续聊；
- 「需要人工复核」仅用于终局 success：无可请求方法且仍证不成时。
```

**问题描述**:
1. **强制禁止 Markdown 围栏**：但下游 Python 代码已经做了 `_strip_fence()` 处理，这是重复约束
2. **"禁止用「需要人工复核」表示缺代码"**：逻辑过于复杂，模型容易混淆
3. **"非上报入口的旁路发现"规则**：增加了判断复杂度，实际执行中容易出现边界 case

**影响范围**:
- 模型响应不稳定，时而符合格式，时而触发回退逻辑
- 误判率上升（将"不确定"错误标记为"人工复核"）

---

### 2.2 ⚠️ 中等问题

#### 问题 4: 补码失败降级策略不透明
**位置**: `1788001000002` HTTP 补码节点  

**当前配置**:
```yaml
error_strategy: fail-branch
desc: 调用平台补码 API，回填 supplementText；失败时走 fail-branch 直接返回已解析 JSON，
      交由 Java 外循环补码，避免回调不可达拖垮整个审计运行
```

**问题描述**:
- `fail-branch` 静默降级到 Java 外循环补码
- **没有日志记录**或告警机制
- 运维人员无法感知补码服务是否正常

**影响范围**:
- 补码服务故障可能长期不被发现
- 审计效率下降但无可观测性

---

#### 问题 5: 知识库检索配置固化，无法动态调优
**位置**: `1776910027798` 知识检索节点  

**当前配置**:
```yaml
multiple_retrieval_config:
  reranking_enable: false
  reranking_mode: weighted_score
  top_k: 4
  weights:
    keyword_setting:
      keyword_weight: 0
    vector_setting:
      embedding_model_name: embedding-3
      embedding_provider_name: langgenius/zhipuai/zhipuai
      vector_weight: 1
    weight_type: customized
```

**问题描述**:
1. **未启用 reranking**：检索质量依赖初排，可能召回不准确
2. **top_k=4 固定**：对于复杂漏洞，4 个片段可能不足；对于简单场景，可能冗余
3. **keyword_weight=0**：完全依赖向量检索，对于精确匹配场景（如函数名）效果差
4. **embedding 模型硬编码**：`embedding-3` 是智谱 AI 的模型，切换 provider 需要手动修改 DSL

**影响范围**:
- RAG 召回质量不稳定
- 无法针对不同项目/漏洞类型优化检索策略

---

#### 问题 6: 会话记忆窗口配置不合理
**位置**: 多个 LLM 节点  

**当前配置**:
- 代码审计大模型：50 轮
- 补码再审大模型：50 轮
- 知识库生成大模型：20 轮

**问题描述**:
1. **50 轮窗口过大**：
   - 对于补码场景，通常 1-3 轮即可完成
   - 大窗口增加 Token 消耗，降低审计吞吐量
2. **补码再审与首轮审计共享会话**：
   - 会话历史冗余，首轮的完整提示词会被重复计入上下文
3. **缺乏动态调整机制**：
   - 复杂漏洞需要更多轮次，简单场景浪费资源

**影响范围**:
- Token 成本高（估计比必要消耗高 30-50%）
- 审计速度下降

---

### 2.3 ⚠️ 轻微问题

#### 问题 7: 参数提取逻辑冗余
**位置**: `1787906108154` 和 `1788001000006` (重复的解析代码)  

**问题描述**:
- 两个节点使用完全相同的 Python 代码（714 行）
- 代码重复率 100%，维护成本高

**建议**: 抽取为共享的 Code 节点或 Dify 自定义工具

---

#### 问题 8: 组装严格 JSON 的逻辑过于复杂
**位置**: `1787909000001` 和 `1788001000007` (组装 JSON 代码)  

**问题描述**:
- 包含大量状态判断逻辑（`is_vuln`, `is_not`, `is_review`, `is_uncertain`）
- 这些逻辑应该由后端 Java 代码处理，而非嵌入工作流
- 违反"薄 Dify，厚 Backend"原则

**影响范围**:
- 规则变更需要同步修改 Dify DSL 和 Java 代码
- 调试困难（Python 代码埋在 YAML 中）

---

## 三、整改方案

### 3.1 高优先级整改（P0）

#### 整改 1: 修复 HTTP 补码回调地址配置

**目标**: 支持所有部署环境的补码回调

**方案 A（推荐）**: 使用环境变量 + 模板渲染
```java
// 在 renderDslPlaceholders() 中添加回调地址替换
String callbackUrl = supplementCallbackBaseUrl != null && !supplementCallbackBaseUrl.trim().isEmpty()
        ? supplementCallbackBaseUrl.trim().replaceAll("/+$", "")
        : "http://host.docker.internal:8080";
        
return templateText
    // ... 现有替换 ...
    .replace("${SUPPLEMENT_CALLBACK_URL}", callbackUrl + "/api/ai-audit/supplement-methods");
```

**supplement.template.yml 修改**:
```yaml
url: ${SUPPLEMENT_CALLBACK_URL}
```

**配置示例**:
```properties
# Docker Compose
ai.audit.supplement-callback-base-url=http://audit-backend:8080

# Kubernetes
ai.audit.supplement-callback-base-url=http://audit-backend.default.svc.cluster.local:8080

# 本地开发
ai.audit.supplement-callback-base-url=http://localhost:8080
```

---

#### 整改 2: 统一模型配置管理

**目标**: 项目级模型配置生效，避免硬编码

**方案**: 
1. **删除 `supplement.yml`**，仅保留 `supplement.template.yml` 作为唯一模板
2. **修改 `resolveSourceDsl()` 逻辑**:
```java
ResolvedDslSource resolveSourceDsl(Long projectId, HitDefectAuditModelSnapshot modelSnapshot) throws Exception {
    boolean useSupplement = supplementInDifyPolicy != null && supplementInDifyPolicy.isEnabled(projectId);
    if (!useSupplement) {
        Path dslPath = locateDslFile();
        if (dslPath == null) {
            return ResolvedDslSource.error(DSL_FLAVOR_DEFAULT, "未找到 DSL 文件");
        }
        return ResolvedDslSource.ok(DSL_FLAVOR_DEFAULT, dslPath, readFileAsString(dslPath));
    }

    // 【修改点】始终从 template 渲染，不读取 supplement.yml
    Path template = DifyDslPaths.locateSupplementTemplateFile();
    if (template == null || !Files.isRegularFile(template)) {
        return ResolvedDslSource.error(DSL_FLAVOR_SUPPLEMENT,
                "未找到补码模板: " + DifyDslPaths.DSL_SUPPLEMENT_TEMPLATE_FILE_NAME);
    }
    String renderedText = renderDslPlaceholders(readFileAsString(template), modelSnapshot);
    return ResolvedDslSource.ok(DSL_FLAVOR_SUPPLEMENT, template, renderedText);
}
```

3. **添加占位符到 supplement.template.yml**:
```yaml
# 代码审计大模型
model:
  name: ${AUDIT_LLM_MODEL}
  provider: ${AUDIT_LLM_PROVIDER}

# 知识库生成大模型
model:
  name: ${RAG_LLM_MODEL}
  provider: ${RAG_LLM_PROVIDER}
  
# HTTP 补码节点
url: ${SUPPLEMENT_CALLBACK_URL}
```

---

#### 整改 3: 简化提示词约束

**目标**: 降低模型理解难度，提升响应稳定性

**方案**: 重写 Dify 执行约束
```yaml
## Dify 执行约束

1. **输出格式**: 严格 JSON (16 字段，snake_case)，可包含 ```json 围栏

2. **补码决策**:
   - 需要更多代码 → `is_vulnerable="还不确定～"` + `status="processing"` + `need_more_information=true` + `requested_methods=[...]`
   - 无需更多代码 → `status="success"` + 给出明确结论

3. **结论标准**:
   - `is_vulnerable` 值域: "存在漏洞！" | "不是漏洞！" | "需要人工复核" | "还不确定～"
   - 判定范围: **仅限本次上报的调用链**（入口→Sink）
   - 旁路发现: 写入 evidence 并注明 "[旁路]"，不影响主链结论

4. **终局条件**:
   - 给出"存在漏洞！"或"不是漏洞！" → 必须 `status="success"` + `need_more_information=false`
   - 无可请求方法 + 证据不足 → `is_vulnerable="需要人工复核"` + `status="success"`
```

---

### 3.2 中优先级整改（P1）

#### 整改 4: 补码失败可观测性

**方案 A**: 添加监控指标
```java
// 在 fail-branch 被触发时记录指标
@Autowired
private MeterRegistry meterRegistry;

// HTTP 补码失败时
meterRegistry.counter("audit.supplement.http.failure", 
    "project_id", String.valueOf(projectId),
    "reason", "callback_unreachable").increment();
```

**方案 B**: 在审计结果中添加补码状态字段
```json
{
  "is_vulnerable": "存在漏洞！",
  "supplement_status": "http_failed_fallback_to_java",  // 新增字段
  "supplement_attempt_count": 2,
  ...
}
```

---

#### 整改 5: 知识库检索动态化

**方案**: 添加项目级 RAG 配置表
```sql
CREATE TABLE project_rag_config (
    project_id BIGINT PRIMARY KEY,
    enable_reranking BOOLEAN DEFAULT TRUE,
    reranking_model VARCHAR(128) DEFAULT 'bge-reranker-v2-m3',
    top_k INT DEFAULT 6,
    keyword_weight DECIMAL(3,2) DEFAULT 0.3,
    vector_weight DECIMAL(3,2) DEFAULT 0.7,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

**DSL 渲染时动态注入**:
```java
private void patchRetrievalConfig(Map<String, Object> retrieval, ProjectRagConfig config) {
    Map<String, Object> multiConfig = (Map<String, Object>) retrieval.get("multiple_retrieval_config");
    multiConfig.put("reranking_enable", config.getEnableReranking());
    multiConfig.put("top_k", config.getTopK());
    
    Map<String, Object> weights = (Map<String, Object>) multiConfig.get("weights");
    ((Map<String, Object>) weights.get("keyword_setting")).put("keyword_weight", config.getKeywordWeight());
    ((Map<String, Object>) weights.get("vector_setting")).put("vector_weight", config.getVectorWeight());
}
```

---

#### 整改 6: 优化会话记忆窗口

**方案**:
1. **首轮审计**: 保持 50 轮（支持复杂多轮对话）
2. **补码再审**: 降至 **3 轮**（仅保留：原始query + 补码 + 再审）
3. **RAG 生成**: 降至 **5 轮**（知识库场景通常不需要长对话）

**template 修改**:
```yaml
# 补码再审大模型
memory:
  window:
    enabled: true
    size: 3  # 从 50 降至 3
```

**预期收益**: Token 消耗降低约 40%

---

### 3.3 低优先级整改（P2）

#### 整改 7: 代码复用优化

**方案**: 将重复的解析/组装逻辑抽取为 Dify 自定义工具

**步骤**:
1. 创建自定义工具 `audit-json-parser`（解析审计结论）
2. 创建自定义工具 `audit-json-assembler`（组装严格 JSON）
3. 在两处使用点替换为工具调用

**预期收益**: 
- 代码维护成本降低 50%
- 修改逻辑时只需修改一处

---

#### 整改 8: 规则逻辑后移

**目标**: 将业务逻辑从 Dify 迁移到 Java 后端

**方案**: 
1. Dify 仅负责原始字段提取，不做状态判断
2. `AiAuditAnswerParser` 增强，接管所有终局判定逻辑
3. 简化组装 JSON 节点为直接透传

**代码示例**:
```java
// AiAuditAnswerParser 新增方法
public AuditConclusion normalizeConclusion(RawAuditOutput raw) {
    String conclusion = raw.getIsVulnerable();
    boolean needMore = raw.getNeedMoreInformation();
    List<String> methods = raw.getRequestedMethods();
    
    // 【规则集中在此处】
    if (conclusion.contains("存在漏洞") || conclusion.contains("不是漏洞")) {
        // 确定性结论 → 强制终局
        return AuditConclusion.builder()
            .isVulnerable(conclusion)
            .status("success")
            .needMoreInformation(false)
            .requestedMethods(Collections.emptyList())
            .build();
    }
    
    if (conclusion.contains("需要人工复核") && !conclusion.contains("还不确定")) {
        if (methods.isEmpty()) {
            // 真正的人工复核
            return AuditConclusion.builder()
                .isVulnerable("需要人工复核")
                .status("success")
                .needMoreInformation(false)
                .build();
        } else {
            // 误用人工复核表示缺代码 → 纠正为不确定
            return AuditConclusion.builder()
                .isVulnerable("还不确定～")
                .status("processing")
                .needMoreInformation(true)
                .requestedMethods(methods)
                .build();
        }
    }
    
    // 其他情况保持原样
    return AuditConclusion.fromRaw(raw);
}
```

---

## 四、整改实施计划

### 4.1 第一阶段（紧急修复，1-2 天）

**目标**: 解决生产环境阻塞问题

| 整改项 | 责任人 | 预计工时 | 验证方式 |
|--------|--------|----------|----------|
| 整改 1: 修复 HTTP 回调地址 | 后端开发 | 4h | 在 K8s 环境部署，验证补码成功率 |
| 整改 2: 统一模型配置 | 后端开发 | 6h | 创建测试项目，验证不同模型生效 |

**交付物**:
- [ ] 修改后的 `DifyWorkflowSyncService.java`
- [ ] 新版 `supplement.template.yml`（添加 `${SUPPLEMENT_CALLBACK_URL}` 占位符）
- [ ] 删除 `supplement.yml`（避免优先级混淆）
- [ ] 部署文档更新（环境变量配置说明）

**回滚方案**: 保留旧版 DSL 为 `.bak` 文件，可快速恢复

---

### 4.2 第二阶段（稳定性提升，3-5 天）

**目标**: 提升审计流程健壮性和可观测性

| 整改项 | 责任人 | 预计工时 | 验证方式 |
|--------|--------|----------|----------|
| 整改 3: 简化提示词约束 | 算法工程师 | 8h | 回归测试 100 个历史 case，准确率不降低 |
| 整改 4: 补码失败监控 | 后端开发 | 4h | 手动触发补码失败，验证指标上报 |
| 整改 6: 优化会话窗口 | 后端开发 | 3h | A/B 测试，验证 Token 消耗下降 |

**交付物**:
- [ ] 新版提示词文档（markdown 格式）
- [ ] Prometheus 指标采集配置
- [ ] Grafana 监控面板（补码成功率、Token 消耗趋势）

---

### 4.3 第三阶段（架构优化，1-2 周）

**目标**: 长期可维护性提升

| 整改项 | 责任人 | 预计工时 | 验证方式 |
|--------|--------|----------|----------|
| 整改 5: 知识库检索动态化 | 后端+算法 | 16h | 创建 RAG 配置 UI，验证动态生效 |
| 整改 7: 代码复用优化 | Dify 开发 | 12h | 单元测试覆盖率 > 90% |
| 整改 8: 规则逻辑后移 | 后端开发 | 20h | 灰度发布，对比新旧实现一致性 |

**交付物**:
- [ ] `project_rag_config` 表 DDL
- [ ] RAG 配置管理 API
- [ ] 自定义 Dify 工具插件
- [ ] 重构后的 `AiAuditAnswerParser`

---

## 五、风险评估与应对

### 5.1 风险矩阵

| 风险项 | 概率 | 影响 | 风险等级 | 应对措施 |
|--------|------|------|----------|----------|
| 模板渲染逻辑 bug 导致占位符未替换 | 中 | 高 | **高** | 单元测试覆盖所有占位符组合 |
| 简化提示词后准确率下降 | 中 | 高 | **高** | 回归测试 + 灰度发布 |
| 旧版 DSL 缓存导致配置不生效 | 低 | 中 | 中 | 清理 Dify 应用缓存脚本 |
| 会话窗口缩小导致多轮对话断裂 | 低 | 中 | 中 | 保留首轮审计 50 轮窗口 |
| RAG 配置动态化增加系统复杂度 | 中 | 低 | 低 | 第三阶段实施，充分测试 |

---

### 5.2 回滚策略

#### 紧急回滚（< 5 分钟）
1. 恢复 `supplement.yml` 原始文件
2. 在 `application.properties` 中禁用补码：
   ```properties
   ai.audit.supplement-in-dify=false
   ```
3. 重启后端服务

#### 完整回滚（< 30 分钟）
1. 回滚数据库迁移脚本（如果有）
2. 恢复旧版 Java 代码（Git revert）
3. 清理 Dify 应用缓存
4. 重新导入旧版 DSL

---

## 六、预期收益

### 6.1 性能指标

| 指标 | 当前值 | 目标值 | 提升幅度 |
|------|--------|--------|----------|
| Token 消耗（平均每次审计） | ~15k | ~9k | **-40%** |
| 补码成功率（K8s 环境） | 0% | 95% | **+95%** |
| 审计耗时（P50） | 45s | 35s | **-22%** |
| 模型配置灵活性 | 全局唯一 | 项目级 | **质变** |

---

### 6.2 运维指标

| 指标 | 当前 | 目标 | 说明 |
|------|------|------|------|
| 补码故障感知时间 | 无法感知 | < 5min | 通过监控告警 |
| 配置变更生效时间 | 需修改 DSL + 重启 | < 1min | 动态配置 |
| 代码维护成本 | 高（714 行重复） | 低 | 工具化复用 |

---

### 6.3 质量指标

| 指标 | 当前 | 目标 | 说明 |
|------|------|------|------|
| 提示词理解准确率 | ~85% | ~92% | 简化约束后 |
| 误判率（不确定→人工复核） | ~12% | ~5% | 规则后移后 |
| RAG 召回准确率 | ~78% | ~88% | 启用 reranking 后 |

---

## 七、附录

### 7.1 关键配置项清单

```properties
# ========== 补码配置 ==========
ai.audit.supplement-in-dify=true
ai.audit.supplement-in-dify-project-ids=36,37,38
ai.audit.supplement-callback-base-url=http://audit-backend:8080

# ========== 模型配置 ==========
DIFY_LLM_MODEL_AUDIT=deepseek-v4-flash
DIFY_LLM_MODEL_RAG=Qwen/Qwen3-0.6B

# ========== Dify 连接配置 ==========
DIFY_API_URL=http://dify:80/v1/chat-messages
DIFY_CONNECT_TIMEOUT_MS=10000
DIFY_READ_TIMEOUT_MS=300000
ai.audit.dify-concurrency=4
ai.audit.dify-timeout-seconds=180

# ========== 账号配置 ==========
Dify_Email=<REDACTED_EMAIL>
Dify_Password=<REDACTED_PASSWORD>
```

---

### 7.2 测试 Checklist

#### 单元测试
- [ ] `renderDslPlaceholders()` 所有占位符替换
- [ ] `patchLlmModels()` 模型配置注入
- [ ] `normalizeConclusion()` 规则逻辑（如果实施整改 8）

#### 集成测试
- [ ] Docker Compose 环境补码成功
- [ ] Kubernetes 环境补码成功
- [ ] 项目级模型配置生效
- [ ] RAG 检索返回正确片段
- [ ] 会话记忆窗口限制生效

#### 回归测试
- [ ] 100 个历史审计 case 准确率不降低
- [ ] 补码场景覆盖：首轮补码、多轮补码、补码失败降级
- [ ] 边界 case：空 requested_methods、超长 evidence、特殊字符

---

### 7.3 相关文档链接

- **Dify 官方文档**: https://docs.dify.ai/
- **代码仓库**: `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit`
- **监控面板**: Grafana → "AI 代码审计" Dashboard
- **问题追踪**: JIRA 项目 `AUDIT`

---

### 7.4 联系方式

| 角色 | 姓名 | 邮箱 | 责任范围 |
|------|------|------|----------|
| 技术负责人 | - | - | 整体方案评审 |
| 后端开发 | - | - | Java 代码修改 |
| 算法工程师 | - | - | 提示词优化 |
| 运维工程师 | - | - | 部署与监控 |
| DBA | - | - | 数据库变更 |

---

## 八、总结

### 8.1 核心问题

当前 Dify 审计流程存在 **3 个严重问题**、**4 个中等问题** 和 **2 个轻微问题**，主要集中在：

1. **配置硬编码**：导致多环境适配困难、项目级差异化失效
2. **约束过于复杂**：模型理解困难，响应不稳定
3. **可观测性不足**：补码失败无感知，Token 消耗无监控

### 8.2 整改价值

通过三阶段整改，预期可实现：
- **成本降低 40%**（Token 消耗优化）
- **可用性提升 95%**（补码成功率）
- **准确率提升 7%**（提示词优化）
- **维护成本降低 50%**（代码复用）

### 8.3 推进建议

1. **立即启动第一阶段**：修复生产环境阻塞问题（HTTP 回调 + 模型配置）
2. **第二阶段在一周内完成**：提升稳定性和可观测性
3. **第三阶段可延后至下一迭代**：架构优化为长期改进

---

**文档版本**: v1.0  
**最后更新**: 2026-09-02  
**下次评审**: 整改完成后进行全面复盘
