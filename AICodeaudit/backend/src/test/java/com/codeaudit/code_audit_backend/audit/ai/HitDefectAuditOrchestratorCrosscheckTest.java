package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A5/TODO-163 方向一锁定：LLM 源发现互证目标选择——
 * OFF 零行为变化 / 来源与判定档过滤 / 主候选去重 / skipAudited 口径 /
 * SAMPLE 确定性抽样（INCONCLUSIVE 全入）。
 */
class HitDefectAuditOrchestratorCrosscheckTest {

    private static VulnerabilityDTO llmFinding(Long id, String proofStatus, String conclusion) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("AUTH_BYPASS");
        v.setDiscoverySource("LLM");
        v.setProofStatus(proofStatus);
        v.setAiAuditConclusion(conclusion);
        return v;
    }

    private static VulnerabilityDTO sastFinding(Long id) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("SQL_INJECTION");
        v.setDiscoverySource("SAST");
        v.setProofStatus("CANDIDATE");
        return v;
    }

    @Test
    void offModeReturnsEmptyRegardlessOfFindings() {
        List<VulnerabilityDTO> all = Arrays.asList(
                llmFinding(1L, "CANDIDATE", null),
                llmFinding(2L, "INCONCLUSIVE", null));
        assertTrue(HitDefectAuditOrchestrator.selectCrosscheckTargets(
                all, Collections.emptyList(), "OFF", 0.2d, false, false).isEmpty());
        assertTrue(HitDefectAuditOrchestrator.selectCrosscheckTargets(
                all, Collections.emptyList(), null, 0.2d, false, false).isEmpty(),
                "null mode 视为 OFF（默认零行为变化）");
    }

    @Test
    void onlyLlmSourceCandidateOrInconclusiveAreEligible() {
        VulnerabilityDTO llmCandidate = llmFinding(1L, "CANDIDATE", null);
        VulnerabilityDTO llmInconclusive = llmFinding(2L, "INCONCLUSIVE", null);
        VulnerabilityDTO llmProven = llmFinding(3L, "PROVEN", null);
        VulnerabilityDTO llmSanitized = llmFinding(4L, "SANITIZED", null);
        VulnerabilityDTO sast = sastFinding(5L);
        VulnerabilityDTO legacyNoSource = llmFinding(6L, "CANDIDATE", null);
        legacyNoSource.setDiscoverySource(null);

        List<VulnerabilityDTO> targets = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                Arrays.asList(llmCandidate, llmInconclusive, llmProven, llmSanitized, sast, legacyNoSource),
                Collections.emptyList(), "FULL", 0.2d, false, false);
        assertEquals(Arrays.asList(2L, 1L), ids(targets),
                "FULL 全入且 INCONCLUSIVE 优先；PROVEN/SANITIZED/SAST/空来源不入");
    }

    @Test
    void mainCandidatesAndAuditedAreDeduplicated() {
        VulnerabilityDTO covered = llmFinding(1L, "CANDIDATE", null);
        VulnerabilityDTO fresh = llmFinding(2L, "CANDIDATE", null);
        VulnerabilityDTO alreadyAudited = llmFinding(3L, "CANDIDATE", "存在漏洞！");

        List<VulnerabilityDTO> targets = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                Arrays.asList(covered, fresh, alreadyAudited),
                Collections.singletonList(covered), "FULL", 0.2d, true, false);
        assertEquals(Collections.singletonList(2L), ids(targets),
                "主候选覆盖的去掉；skipAudited 下已有结论的跳过");

        List<VulnerabilityDTO> forceTargets = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                Arrays.asList(covered, fresh, alreadyAudited),
                Collections.singletonList(covered), "FULL", 0.2d, true, true);
        assertEquals(Arrays.asList(2L, 3L), ids(forceTargets),
                "force 例外：已审的也入（重审语义）");
    }

    @Test
    void sampleModeIsDeterministicAndInconclusiveAlwaysIncluded() {
        VulnerabilityDTO inconclusive = llmFinding(101L, "INCONCLUSIVE", null);
        List<VulnerabilityDTO> pool = new ArrayList<>();
        pool.add(inconclusive);
        for (long id = 1L; id <= 50L; id++) {
            pool.add(llmFinding(id, "CANDIDATE", null));
        }

        List<VulnerabilityDTO> first = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                pool, Collections.emptyList(), "SAMPLE", 0.2d, false, false);
        List<VulnerabilityDTO> second = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                pool, Collections.emptyList(), "SAMPLE", 0.2d, false, false);
        assertEquals(ids(first), ids(second), "同输入同输出（确定性抽样可复现）");
        assertTrue(ids(first).contains(101L), "INCONCLUSIVE 判定全入样");
        double ratio = (first.size() - 1) / 50d;
        assertTrue(ratio < 0.6d, "0.2 抽样比例合理（实际 " + ratio + "）");

        List<VulnerabilityDTO> zeroRate = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                pool, Collections.emptyList(), "SAMPLE", 0d, false, false);
        assertEquals(Collections.singletonList(101L), ids(zeroRate), "rate=0 仅剩 INCONCLUSIVE 全入档");

        List<VulnerabilityDTO> fullRate = HitDefectAuditOrchestrator.selectCrosscheckTargets(
                pool, Collections.emptyList(), "SAMPLE", 1.0d, false, false);
        assertEquals(51, fullRate.size(), "rate=1.0 等价 FULL");
    }

    @Test
    void llmSourceDetectionIsCaseInsensitiveAndNullSafe() {
        assertTrue(HitDefectAuditOrchestrator.isLlmSourceVulnerability(llmFinding(1L, "CANDIDATE", null)));
        VulnerabilityDTO lower = llmFinding(2L, "CANDIDATE", null);
        lower.setDiscoverySource("llm");
        assertTrue(HitDefectAuditOrchestrator.isLlmSourceVulnerability(lower));
        assertFalse(HitDefectAuditOrchestrator.isLlmSourceVulnerability(sastFinding(3L)));
        assertFalse(HitDefectAuditOrchestrator.isLlmSourceVulnerability(null));
    }

    private static List<Long> ids(List<VulnerabilityDTO> findings) {
        List<Long> out = new ArrayList<>();
        for (VulnerabilityDTO f : findings) {
            out.add(f.getId());
        }
        return out;
    }
}
