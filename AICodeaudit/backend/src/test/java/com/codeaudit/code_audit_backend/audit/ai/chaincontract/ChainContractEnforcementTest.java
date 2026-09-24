package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S2 PR-2 验收：漏链 100% 触发 repair/标记——执法核（CLEAN 不触发、违规必 repair、
 * 补齐 REPAIRED、仍脏/无执行器 VIOLATED）+ 标记幂等。
 */
class ChainContractEnforcementTest {

    private static AuditChain chain(String method) {
        MethodRef entry = MethodRef.builder().file("src/E.java").method("entry").build();
        MethodRef sink = MethodRef.builder().file("src/S.java").method(method).build();
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, Arrays.asList(entry, sink)))
                .sink(sink)
                .edges(Collections.singletonList(AuditChainEdge.builder()
                        .from(entry).to(sink).kind(ChainEdgeKind.STATIC_CALL)
                        .origin(EdgeOrigin.SAST_SEEDED).build()))
                .build();
    }

    private static String hash64(char c) {
        StringBuilder sb = new StringBuilder(64);
        for (int i = 0; i < 64; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    private static ChainContractAnswer.ChainDisposition disposition(String chainId, String verdict,
                                                                    boolean withEvidence) {
        ChainContractAnswer.ChainDisposition d = new ChainContractAnswer.ChainDisposition();
        d.setChainId(chainId);
        d.setVerdict(verdict);
        if ("REFUTED".equals(verdict)) {
            d.setRefuteReason("SANITIZER_ON_ALL_PATHS");
            if (withEvidence) {
                ChainContractAnswer.EvidenceLine line = new ChainContractAnswer.EvidenceLine();
                line.setFile("src/B.java");
                line.setLineStart(3);
                d.getEvidenceRefs().add(line);
            }
        }
        return d;
    }

    private static String answerJson(ChainContractAnswer.ChainDisposition... dispositions) {
        StringBuilder sb = new StringBuilder("{\"chains\":[");
        for (int i = 0; i < dispositions.length; i++) {
            ChainContractAnswer.ChainDisposition d = dispositions[i];
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"chainId\":\"").append(d.getChainId()).append("\",\"verdict\":\"")
                    .append(d.getVerdict()).append('"');
            if (d.getRefuteReason() != null) {
                sb.append(",\"refuteReason\":\"").append(d.getRefuteReason()).append('"');
            }
            if (!d.getEvidenceRefs().isEmpty()) {
                sb.append(",\"evidenceRefs\":[{\"file\":\"src/B.java\",\"lineStart\":3}]");
            }
            sb.append('}');
        }
        return sb.append("]}").toString();
    }

    @Test
    void 干净输出_不触发repair() {
        AuditChain c1 = chain("a");
        AtomicInteger repairs = new AtomicInteger();
        ChainContractEnforcement.Result result = ChainContractEnforcement.enforce(
                Collections.singletonList(c1),
                answerJson(disposition(c1.getChainId(), "CONFIRMED", false)),
                v -> {
                    repairs.incrementAndGet();
                    return null;
                }, 1);
        assertEquals(ChainContractEnforcement.Outcome.CLEAN, result.outcome);
        assertEquals(0, result.repairRounds);
        assertEquals(0, repairs.get());
    }

    @Test
    void 漏链_必触发repair_补齐后REPAIRED() {
        AuditChain c1 = chain("a");
        AuditChain c2 = chain("b");
        AtomicInteger repairs = new AtomicInteger();
        ChainContractEnforcement.Result result = ChainContractEnforcement.enforce(
                Arrays.asList(c1, c2),
                answerJson(disposition(c1.getChainId(), "CONFIRMED", false)), // 漏 c2
                v -> {
                    repairs.incrementAndGet();
                    // 补齐 c2 处置
                    return answerJson(disposition(c1.getChainId(), "CONFIRMED", false),
                            disposition(c2.getChainId(), "REFUTED", true));
                }, 1);
        assertEquals(ChainContractEnforcement.Outcome.REPAIRED, result.outcome);
        assertEquals(1, result.repairRounds);
        assertEquals(1, repairs.get());
        assertEquals(2, result.answer.getChains().size());
    }

    @Test
    void repair后仍脏_VIOLATED且不重试超轮() {
        AuditChain c1 = chain("a");
        AuditChain c2 = chain("b");
        AtomicInteger repairs = new AtomicInteger();
        ChainContractEnforcement.Result result = ChainContractEnforcement.enforce(
                Arrays.asList(c1, c2),
                answerJson(disposition(c1.getChainId(), "CONFIRMED", false)),
                v -> {
                    repairs.incrementAndGet();
                    return answerJson(disposition(c1.getChainId(), "INCONCLUSIVE", false)); // 仍漏 c2
                }, 1);
        assertEquals(ChainContractEnforcement.Outcome.VIOLATED, result.outcome);
        assertEquals(1, repairs.get()); // 轮数上限 1，不无限重试
        assertEquals(Collections.singletonList(c2.getChainId()), result.violations.missingChainIds);
    }

    @Test
    void 无执行器或轮数为0_直接VIOLATED_repair失败返回空也VIOLATED() {
        AuditChain c1 = chain("a");
        assertEquals(ChainContractEnforcement.Outcome.VIOLATED,
                ChainContractEnforcement.enforce(Collections.singletonList(c1),
                        "完全无关的输出", null, 1).outcome);
        assertEquals(ChainContractEnforcement.Outcome.VIOLATED,
                ChainContractEnforcement.enforce(Collections.singletonList(c1),
                        "完全无关的输出", v -> "修复", 0).outcome);
        // repair 执行器返回空（LLM 失败/取消）→ VIOLATED（触发过 1 轮）
        ChainContractEnforcement.Result failed = ChainContractEnforcement.enforce(
                Collections.singletonList(c1), "完全无关的输出", v -> null, 1);
        assertEquals(ChainContractEnforcement.Outcome.VIOLATED, failed.outcome);
        assertEquals(1, failed.repairRounds);
    }

    @Test
    void 期望为空_CLEAN不执法() {
        ChainContractEnforcement.Result result = ChainContractEnforcement.enforce(
                new ArrayList<AuditChain>(), "任意", v -> "x", 1);
        assertEquals(ChainContractEnforcement.Outcome.CLEAN, result.outcome);
        assertNull(result.answer);
    }

    // ------------------------------------------------------------------
    // 标记幂等（落库闸）
    // ------------------------------------------------------------------

    @Test
    void 标记_追加与幂等_无违规原样返回() {
        ChainSupersetVerifier.Violations violations = new ChainSupersetVerifier.Violations();
        violations.missingChainIds.add(hash64('a'));
        violations.refutedWithoutEvidence.add(hash64('b'));

        String marked = ChainContractMarker.appendMarker("原始答案", violations);
        assertTrue(marked.startsWith("原始答案"));
        assertTrue(marked.contains(ChainContractMarker.VIOLATION_MARKER_PREFIX));
        assertTrue(marked.contains("missing=1 refutedNoEvidence=1"));
        // 幂等：重复追加不产生第二份
        assertEquals(marked, ChainContractMarker.appendMarker(marked, violations));
        // 无违规原样返回
        assertEquals("答案", ChainContractMarker.appendMarker("答案",
                new ChainSupersetVerifier.Violations()));
    }

    // ------------------------------------------------------------------
    // PR-3：判定映射（落链表前的清洗）
    // ------------------------------------------------------------------

    @Test
    void 判定映射_合规判定保留_不合规REFUTED与未知verdict跳过() {
        ChainContractAnswer answer = new ChainContractAnswer();
        answer.setChainsPresent(true);
        answer.getChains().add(disposition(hash64('a'), "CONFIRMED", false));
        // REFUTED 带原因与证据 → 保留
        ChainContractAnswer.ChainDisposition okRefuted = disposition(hash64('b'), "REFUTED", true);
        answer.getChains().add(okRefuted);
        // REFUTED 缺证据（无 evidence 构造）→ 跳过
        ChainContractAnswer.ChainDisposition badRefuted = new ChainContractAnswer.ChainDisposition();
        badRefuted.setChainId(hash64('c'));
        badRefuted.setVerdict("REFUTED");
        badRefuted.setRefuteReason("SANITIZER_ON_ALL_PATHS");
        answer.getChains().add(badRefuted);
        // 未知 verdict → 跳过
        ChainContractAnswer.ChainDisposition unknown = new ChainContractAnswer.ChainDisposition();
        unknown.setChainId(hash64('d'));
        unknown.setVerdict("MAYBE");
        answer.getChains().add(unknown);

        java.util.List<com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict> verdicts =
                ChainContractVerdicts.fromDispositions(answer, "glm-test");
        assertEquals(2, verdicts.size());
        assertEquals(hash64('a'), verdicts.get(0).getChainId());
        assertEquals(com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict.Verdict.CONFIRMED,
                verdicts.get(0).getVerdict());
        assertEquals("glm-test", verdicts.get(0).getModel());
        assertEquals(com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict.Verdict.REFUTED,
                verdicts.get(1).getVerdict());
        assertEquals(1, verdicts.get(1).getEvidenceRefs().size());
        // 空输入安全
        assertTrue(ChainContractVerdicts.fromDispositions(null, "m").isEmpty());
    }
}
