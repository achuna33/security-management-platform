package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Constructor;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 审计默认模型的取值口径（工作台整改第 32 条）。
 *
 * <p>2026-12-21 现网：页面（抽屉的重新审计下拉、就绪检查、模型选择接口）读的是模型注册表的用途绑定——
 * 审计 glm-4.5；而审计请求不带模型时（工作台批量审计、接口点名审计），编排器直接读旧环境变量
 * {@code DIFY_LLM_MODEL_AUDIT}——glm-5.3。同一个「默认模型」两个来源，批量审计一直用 glm-5.3，页面却写 glm-4.5，
 * 在抽屉里点「重新审计」又真的用 glm-4.5。注册表启用后模型选择只写绑定不写环境变量（ADR-3「不双写」），
 * 其余读默认模型的地方都走 {@code boundModelOrEnv}（绑定优先、旧键兜底），只有编排器漏了。</p>
 *
 * <p>口径：请求带的 → 项目覆盖 → 注册表用途绑定 → 旧环境变量键。注册表不可用（没注入、读取失败）时行为与原来一致。</p>
 */
class HitDefectAuditDefaultModelTest {

    private static final String LEGACY_AUDIT_KEY = "DIFY_LLM_MODEL_AUDIT";
    private static final String LEGACY_RAG_KEY = "DIFY_LLM_MODEL_RAG";

    private AiModelRegistryCompatService registryCompat;
    private HitDefectAuditOrchestrator orchestrator;

    @BeforeEach
    void setUp() throws Exception {
        EnvVariableRepository envVariableRepository = mock(EnvVariableRepository.class);
        // 现网的旧环境变量键
        when(envVariableRepository.findByVarName(LEGACY_AUDIT_KEY)).thenReturn(Optional.of(env("glm-5.3")));
        when(envVariableRepository.findByVarName(LEGACY_RAG_KEY)).thenReturn(Optional.of(env("Qwen/Qwen3-0.6B")));
        registryCompat = mock(AiModelRegistryCompatService.class);
        // 现网的注册表用途绑定（页面读的就是它）
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.AUDIT_LLM), eq(LEGACY_AUDIT_KEY))).thenReturn("glm-4.5");
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.RAG_LLM), eq(LEGACY_RAG_KEY))).thenReturn("glm-5.3");

        Object[] args = new Object[27];
        args[6] = envVariableRepository;
        Constructor<?> constructor = HitDefectAuditOrchestrator.class.getConstructors()[0];
        orchestrator = (HitDefectAuditOrchestrator) constructor.newInstance(args);
        ReflectionTestUtils.setField(orchestrator, "aiModelRegistryCompat", registryCompat);
    }

    private static EnvVariable env(String value) {
        EnvVariable variable = new EnvVariable();
        variable.setVarValue(value);
        variable.setEnabled(true);
        return variable;
    }

    private static HitDefectAuditOptions options(HitDefectAuditModelSnapshot provided) {
        return HitDefectAuditOptions.builder().projectId(64L).modelSnapshot(provided).build();
    }

    private HitDefectAuditModelSnapshot resolve(HitDefectAuditModelSnapshot provided, ProjectConfigDTO config) {
        return ReflectionTestUtils.invokeMethod(orchestrator, "resolveModelSnapshot", options(provided), config);
    }

    @Test
    void 没带模型时默认取注册表的审计绑定_而不是旧环境变量键() {
        HitDefectAuditModelSnapshot snapshot = resolve(null, new ProjectConfigDTO());

        assertEquals("glm-4.5", snapshot.getLlmModelAudit(),
                "页面写的默认模型是注册表绑定；审计实际用的默认模型必须和它是同一个");
        assertEquals("glm-5.3", snapshot.getLlmModelRag(), "RAG 同理");
    }

    @Test
    void 请求带的模型最优先() {
        HitDefectAuditModelSnapshot snapshot = resolve(
                HitDefectAuditModelSnapshot.builder().llmModelAudit("glm-4.7").llmModelRag("glm-4.7").build(),
                new ProjectConfigDTO());

        assertEquals("glm-4.7", snapshot.getLlmModelAudit());
        assertEquals("glm-4.7", snapshot.getLlmModelRag());
    }

    @Test
    void 项目覆盖优先于注册表绑定() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditModel("glm-4.6");
        config.setAiRagModel("glm-4.6");

        HitDefectAuditModelSnapshot snapshot = resolve(null, config);

        assertEquals("glm-4.6", snapshot.getLlmModelAudit());
        assertEquals("glm-4.6", snapshot.getLlmModelRag());
    }

    @Test
    void 注册表没有绑定_或注册表没启用时_退回旧环境变量键() {
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.AUDIT_LLM), eq(LEGACY_AUDIT_KEY))).thenReturn("");
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.RAG_LLM), eq(LEGACY_RAG_KEY))).thenReturn("");

        HitDefectAuditModelSnapshot snapshot = resolve(null, new ProjectConfigDTO());

        assertEquals("glm-5.3", snapshot.getLlmModelAudit(), "与改动前一致");
        assertEquals("Qwen/Qwen3-0.6B", snapshot.getLlmModelRag());
    }

    @Test
    void 注册表没注入时_退回旧环境变量键() {
        ReflectionTestUtils.setField(orchestrator, "aiModelRegistryCompat", null);

        assertEquals("glm-5.3", resolve(null, new ProjectConfigDTO()).getLlmModelAudit());
    }

    @Test
    void 读注册表失败时_退回旧环境变量键而不是让审计失败() {
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.AUDIT_LLM), eq(LEGACY_AUDIT_KEY)))
                .thenThrow(new IllegalStateException("registry down"));
        when(registryCompat.boundModelOrEnv(eq(AiPurpose.RAG_LLM), eq(LEGACY_RAG_KEY)))
                .thenThrow(new IllegalStateException("registry down"));

        HitDefectAuditModelSnapshot snapshot = resolve(null, new ProjectConfigDTO());

        assertEquals("glm-5.3", snapshot.getLlmModelAudit());
        assertEquals("Qwen/Qwen3-0.6B", snapshot.getLlmModelRag());
    }

    @Test
    void 对话输入在快照没有模型时_也按同一口径兜底() {
        @SuppressWarnings("unchecked")
        Map<String, Object> auditInputs = ReflectionTestUtils.invokeMethod(
                orchestrator, "buildChatInputs", "defect_audit", null);
        @SuppressWarnings("unchecked")
        Map<String, Object> ragInputs = ReflectionTestUtils.invokeMethod(
                orchestrator, "buildChatInputs", "rag_chat", null);
        @SuppressWarnings("unchecked")
        Map<String, Object> withSnapshot = ReflectionTestUtils.invokeMethod(orchestrator, "buildChatInputs",
                "defect_audit", HitDefectAuditModelSnapshot.builder().llmModelAudit("glm-x").build());

        assertEquals("glm-4.5", auditInputs.get("llm_model"));
        assertEquals("glm-5.3", ragInputs.get("llm_model"));
        assertEquals("glm-x", withSnapshot.get("llm_model"), "快照里有模型时不兜底");
    }
}
