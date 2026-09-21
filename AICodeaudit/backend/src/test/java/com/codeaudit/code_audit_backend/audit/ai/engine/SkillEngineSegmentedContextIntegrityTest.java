package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * §8.4 门禁 #14（集成级）：大调用链多轮 SEGMENTED 补码后——
 * ① context_metadata_json 持久化完整（mode/contextVersion 单调/contextHash 形态）；
 * ② 历史截断后必要上下文不丢失（首条调用链载体保留 + 裁剪占位 + 最近轮保留）；
 * ③ 会话污染（版本回退/载体被裁）→ Invoker 以 AUDIT_CONTEXT_INCOMPLETE 快速失败（FULL_ONCE 重建由重新审计触发）。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SkillEngineSegmentedContextIntegrityTest {

    @Mock
    private AiChatMessageRepository messageRepository;

    @Mock
    private SkillEngineConfigService configService;

    @Mock
    private SharedModelConfigResolver resolver;

    private final List<AiChatMessage> messages = new ArrayList<>();
    private final AtomicLong idSeq = new AtomicLong(1);
    private AuditChatHistoryReplayer replayer;
    private SkillEngineInvoker invoker;

    @BeforeEach
    void setUp() {
        messages.clear();
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(1L))
                .thenAnswer(inv -> new ArrayList<>(messages));
        when(messageRepository.save(any())).thenAnswer(inv -> {
            AiChatMessage row = inv.getArgument(0);
            row.setId(idSeq.getAndIncrement());
            messages.add(row);
            return row;
        });

        replayer = new AuditChatHistoryReplayer(messageRepository);
        ReflectionTestUtils.setField(replayer, "maxMessages", 3);
        ReflectionTestUtils.setField(replayer, "maxCharsPerMessage", 4000);
        invoker = new SkillEngineInvoker(configService, replayer, resolver);
        ReflectionTestUtils.setField(invoker, "timeoutSeconds", 30);
        ReflectionTestUtils.setField(invoker, "rateLimitMaxRetries", 0);
        ReflectionTestUtils.setField(invoker, "rateLimitRetryBaseDelaySeconds", 1);

        when(configService.get()).thenReturn(new SkillEngineConfig());
        SharedModelConfig ok = new SharedModelConfig();
        ok.setOk(true);
        ok.setSource(SharedModelConfig.SOURCE_SHARED);
        ok.setProviderId("zhipuai");
        ok.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        ok.setEndpoint("https://h.example/v1");
        ok.setApiKey("k");
        ok.setApiKeyConfigured(true);
        ok.setModel("glm-4.7");
        ok.setModelNameSource(SharedModelConfig.MODEL_SOURCE_LLM_AUDIT_MODEL);
        when(resolver.resolve(anyString(), anyString(), anyString())).thenReturn(ok);
        when(resolver.resolve(anyString(), eq(null), eq(null))).thenReturn(ok);
        when(resolver.resolve((String) null)).thenReturn(ok);
    }

    /** 模拟编排层写入一条带 §5.5 元数据的消息（与 buildContextMetadata 同构）。 */
    private void persistRound(String role, String category, String content, String mode, Integer version) {
        AiChatMessage row = new AiChatMessage();
        row.setSessionId(1L);
        row.setRole(role);
        row.setCategory(category);
        row.setContent(content);
        row.setMessageTime(new java.util.Date());
        if (mode != null) {
            com.alibaba.fastjson2.JSONObject meta = new com.alibaba.fastjson2.JSONObject();
            meta.put("mode", mode);
            meta.put("contextVersion", version);
            meta.put("contextHash", "sha256:" + SharedModelConfigStore.sha256(content));
            meta.put("methodIdsCount", 12);
            meta.put("checkpoint", false);
            row.setContextMetadataJson(meta.toJSONString());
        }
        messageRepository.save(row);
    }

    @Test
    void multiRoundSegmentedChainStaysIntactUnderTruncation() {
        // 首轮 FULL_ONCE（完整调用链载体）+ 三轮 SEGMENTED + 补码轮
        persistRound("user", "prompt", "FULL_ONCE 完整调用链：main->a->b->sink（12 帧）", "FULL_ONCE", 1);
        persistRound("assistant", "response", "首轮结论：还不确定～，需第 5 帧方法体", null, null);
        persistRound("user", "prompt", "SEGMENTED 第2批：帧 4-8 代码", "SEGMENTED", 2);
        persistRound("assistant", "response", "已核对帧 4-6", null, null);
        persistRound("user", "prompt", "SEGMENTED 第3批：帧 9-12 代码", "SEGMENTED", 3);
        persistRound("assistant", "response", "已核对帧 9-10，仍缺 filter 方法", null, null);
        persistRound("user", "prompt", "补码：com.x.Filter#check", "SEGMENTED", 4);
        persistRound("assistant", "response", "终局结论", null, null);

        // ① 上下文链完整（版本单调 + 载体保留）
        AuditChatHistoryReplayer.ContextChainReport report = replayer.inspectContextChain(1L);
        assertTrue(report.isIntact(), report.getReason());
        assertEquals(4, report.getContextVersions());
        assertEquals("SEGMENTED", report.getLastMode());

        // ② 预算截断后：首条调用链载体保留 + 占位 + 最近轮保留（必要上下文不丢失）
        List<AuditLlmMessage> replayed = replayer.replayHistory(1L);
        assertEquals(3, replayed.size());
        assertTrue(replayed.get(0).getContent().startsWith("FULL_ONCE 完整调用链"));
        assertTrue(replayed.get(1).getContent().contains("已按预算裁剪"));
        assertEquals("终局结论", replayed.get(2).getContent());

        // ③ 组装请求：回放历史 + 本轮 prompt 置末
        List<AuditLlmMessage> request = replayer.buildMessages(1L, "新一轮补码");
        assertEquals(4, request.size());
        assertEquals("新一轮补码", request.get(request.size() - 1).getContent());

        // 元数据持久化形态：每轮 SKILL user 消息均带 mode/version/hash
        long withMeta = messages.stream()
                .filter(m -> "user".equals(m.getRole()) && m.getContextMetadataJson() != null)
                .count();
        assertEquals(4, withMeta);
        AiChatMessage first = messages.get(0);
        assertNotNull(first.getContextMetadataJson());
        assertTrue(first.getContextMetadataJson().contains("\"contextVersion\":1"));
        assertTrue(first.getContextMetadataJson().contains("sha256:"));
    }

    @Test
    void oversizedFullOnceCarrierReplaysVerbatimSoChainStaysIntact() {
        // 线上缺陷回归：FULL_ONCE 载体（实测 ~12.7k 字符）远超单条回放上限（默认 6000），
        // 曾被 cap() 截断后 inspectContextChain 误判 CALL_CHAIN_CARRIER_TRUNCATED，
        // 导致所有漏洞 AI 审计在调用模型前快速失败（AUDIT_CONTEXT_INCOMPLETE）
        char[] carrierPad = new char[5000];
        java.util.Arrays.fill(carrierPad, '帧');
        String carrier = "FULL_ONCE 完整调用链：main->a->b->sink（12 帧）\n" + new String(carrierPad);
        assertTrue(carrier.length() > 4000);
        char[] answerPad = new char[4500];
        java.util.Arrays.fill(answerPad, '答');
        persistRound("user", "prompt", carrier, "FULL_ONCE", 1);
        persistRound("assistant", "response", "首轮结论：" + new String(answerPad), null, null);
        persistRound("user", "prompt", "补码：com.x.Filter#check", "SEGMENTED", 2);

        // ① 载体超限不再被判 CALL_CHAIN_CARRIER_TRUNCATED
        AuditChatHistoryReplayer.ContextChainReport report = replayer.inspectContextChain(1L);
        assertTrue(report.isIntact(), report.getReason());

        // ② 载体逐字回放（不截断）；非载体消息仍受单条上限约束
        List<AuditLlmMessage> replayed = replayer.replayHistory(1L);
        assertEquals(3, replayed.size());
        assertEquals(carrier, replayed.get(0).getContent());
        assertTrue(replayed.get(1).getContent().endsWith("...(历史截断)"));
        assertEquals("补码：com.x.Filter#check", replayed.get(2).getContent());

        // ③ Invoker 不再以 AUDIT_CONTEXT_INCOMPLETE 快速失败（继续走到直连，失败应为网络/配置类）
        SkillEngineInvoker.EngineStreamOutcome outcome =
                invoker.stream(1L, "继续补码", "glm-4.7", null, null, null);
        assertNotNull(outcome.getErrorCode());
        assertFalse(ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode().equals(outcome.getErrorCode()));
    }

    @Test
    void versionRegressionFailsFastWithContextIncomplete() {
        persistRound("user", "prompt", "FULL_ONCE 完整调用链", "FULL_ONCE", 1);
        persistRound("assistant", "response", "ok", null, null);
        persistRound("user", "prompt", "SEGMENTED 第3批", "SEGMENTED", 3);
        // 跨实例/重置污染：版本回退到 2
        persistRound("user", "prompt", "SEGMENTED 第2批（陈旧回放）", "SEGMENTED", 2);

        AuditChatHistoryReplayer.ContextChainReport report = replayer.inspectContextChain(1L);
        assertFalse(report.isIntact());
        assertTrue(report.getReason().contains("CONTEXT_VERSION_REGRESSION"));

        // Invoker 在直连调用前快速失败（无网络副作用：早于 client 构建返回）
        SkillEngineInvoker.EngineStreamOutcome outcome =
                invoker.stream(1L, "继续补码", "glm-4.7", null, null, null);
        assertEquals(ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode(), outcome.getErrorCode());
        assertTrue(outcome.getError().contains("上下文链不完整"));
        assertTrue(outcome.getError().contains("FULL_ONCE"));
        assertEquals(SharedModelConfig.SOURCE_SHARED, outcome.getModelSource());
    }

    @Test
    void freshSessionSkipsChainCheckAndProceedsToClient() {
        // 新会话无历史：链检查跳过，不应因上下文原因失败（会走到直连；本用例无真实端点，
        // 期望得到的是网络/配置类错误码而非 AUDIT_CONTEXT_INCOMPLETE）
        SkillEngineInvoker.EngineStreamOutcome outcome =
                invoker.stream(1L, "首轮 FULL_ONCE", "glm-4.7", null, null, null);
        assertNotNull(outcome.getErrorCode());
        assertFalse(ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode().equals(outcome.getErrorCode()));
    }
}
