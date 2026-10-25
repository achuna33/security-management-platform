package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainFusionSettings;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-153/PR-F：链融合模式门控（DC5）——OFF/SHADOW/ENFORCE 与旧开关兼容的编排器级不变量。
 * <p>
 * 以 CALLS_REAL_METHODS mock 规避巨型构造器，反射驱动私有 appendChainContractSection：
 * <ul>
 *   <li>OFF：无链段、无事件、无 store 交互（kill switch）；</li>
 *   <li>SHADOW：prompt 字节级不变（不含 known_chains），不取期望链；</li>
 *   <li>ENFORCE：注入链段（known_chains）；</li>
 *   <li>兼容：设置 Bean 缺席 + 旧开关 true 等价 ENFORCE；</li>
 *   <li>截断：41 条链 → CHAIN_CONTRACT_TRUNCATED 事件。</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
class ChainFusionModeGateTest {

    @Mock
    private AuditChainStoreService auditChainStoreService;
    @Mock
    private AiAuditLogService aiAuditLogService;

    private HitDefectAuditOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        orchestrator = Mockito.mock(HitDefectAuditOrchestrator.class,
                Mockito.withSettings().defaultAnswer(org.mockito.Answers.CALLS_REAL_METHODS));
        ReflectionTestUtils.setField(orchestrator, "auditChainStoreService", auditChainStoreService);
        ReflectionTestUtils.setField(orchestrator, "aiAuditLogService", aiAuditLogService);
        ReflectionTestUtils.setField(orchestrator, "chainInjectMax", 40);
        ReflectionTestUtils.setField(orchestrator, "chainEnumSource", "INJECT");
        ReflectionTestUtils.setField(orchestrator, "chainContractEnabledRaw", "false");
    }

    private void mode(String modeRaw, boolean legacy) {
        ReflectionTestUtils.setField(orchestrator, "chainFusionSettings",
                new ChainFusionSettings(modeRaw, Boolean.toString(legacy), "INJECT", 200, 1.0));
    }

    private static AuditChain chain(int index) {
        MethodRef entry = MethodRef.builder().file("src/E.java").method("entry").build();
        MethodRef sink = MethodRef.builder().file("src/S" + index + ".java").method("m" + index).build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, Arrays.asList(entry, sink)))
                .sink(sink)
                .ruleKey("r").ruleVersion("v")
                .edges(Collections.singletonList(AuditChainEdge.builder()
                        .from(entry).to(sink)
                        .kind(ChainEdgeKind.STATIC_CALL).origin(EdgeOrigin.SAST_SEEDED).build()))
                .entry(EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/x").build())
                .source(ChainSource.SAST)
                .build();
    }

    private static List<AuditChain> chains(int count) {
        List<AuditChain> list = new ArrayList<AuditChain>(count);
        for (int i = 0; i < count; i++) {
            list.add(chain(i));
        }
        return list;
    }

    private String append(String prompt, long defectId) {
        // TODO-172：appendChainContractSection 增第三参 archiveSession（预扫描用）；
        // 测试传 null + 预扫描组件未注入（required=false 缺席）→ 行为与旧签名等价
        return ReflectionTestUtils.invokeMethod(orchestrator, "appendChainContractSection",
                prompt, defectId, null);
    }

    @Test
    void OFF_无链段无事件无store交互() {
        mode("OFF", true); // 旧开关 true 也被显式 OFF 压过（kill switch）
        String result = append("BASE PROMPT", 99L);
        assertEquals("BASE PROMPT", result);
        assertFalse(result.contains("known_chains"));
        Mockito.verifyNoInteractions(auditChainStoreService, aiAuditLogService);
    }

    @Test
    void SHADOW_prompt字节级不变_不取期望链() {
        mode("SHADOW", false);
        // 不 stub store：SHADOW 门控在取期望链之前就早退（若取了链则下方 verify(never()) 失败）
        String result = append("BASE PROMPT", 99L);
        assertEquals("BASE PROMPT", result);
        assertFalse(result.contains("known_chains"));
        verify(auditChainStoreService, never()).findByVulnerabilityId(any(Long.class));
        Mockito.verifyNoInteractions(aiAuditLogService);
    }

    @Test
    void ENFORCE_注入链段() {
        mode("ENFORCE", false);
        when(auditChainStoreService.findByVulnerabilityId(99L)).thenReturn(chains(2));
        String result = append("BASE PROMPT", 99L);
        assertTrue(result.contains("known_chains"));
        assertTrue(result.length() > "BASE PROMPT".length());
    }

    @Test
    void 兼容_设置Bean缺席且旧开关true_等价ENFORCE() {
        ReflectionTestUtils.setField(orchestrator, "chainFusionSettings", (Object) null);
        ReflectionTestUtils.setField(orchestrator, "chainContractEnabledRaw", "true");
        when(auditChainStoreService.findByVulnerabilityId(99L)).thenReturn(chains(2));
        String result = append("BASE PROMPT", 99L);
        assertTrue(result.contains("known_chains"), "settings 缺席 + 旧开关 true → 注入（回滚安全）");
    }

    @Test
    void 截断_41条链_注入40并记CHAIN_CONTRACT_TRUNCATED() {
        mode("ENFORCE", false);
        when(auditChainStoreService.findByVulnerabilityId(99L)).thenReturn(chains(41));
        String result = append("BASE PROMPT", 99L);
        assertTrue(result.contains("<known_chains count=\"40\">"));
        assertFalse(result.contains("truncated=\"true\""), "cap 由调用方保证，不再内部截断标注");

        ArgumentCaptor<com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord> captor =
                ArgumentCaptor.forClass(com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord.class);
        verify(aiAuditLogService).record(captor.capture());
        assertEquals("CHAIN_CONTRACT_TRUNCATED", captor.getValue().getEventType());
    }
}
