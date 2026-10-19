package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 证据完整性护栏回归（2026-10 整改：默认值 关闭→开启）：
 * 护栏开启时，"AI 否定结论 + 引擎证据不完整"必须转人工复核——
 * 护栏关闭会让证据链断裂被 AI 当作"不是漏洞"落定，静默漏检。
 * 同时锁定配置文件默认值，防止被悄悄改回。
 */
class EvidenceGuardTest {

    private static CallChainAuditContext context(AuditEvidenceContext evidence) {
        return CallChainAuditContext.builder()
                .auditEvidence(evidence)
                .build();
    }

    private static AuditEvidenceContext completeEvidence() {
        return AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(true)
                .build();
    }

    private static AuditEvidenceContext incompleteEvidence() {
        return AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(false)
                .degradationReason("chains truncated")
                .build();
    }

    @Test
    void guardOnForcesReviewWhenEvidenceIncompleteAndConclusionNegative() {
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "不是漏洞", true),
                "护栏开启：否定结论 + 证据不完整 → 强制人工复核");
    }

    @Test
    void guardOnDoesNotForceReviewWhenEvidenceComplete() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(completeEvidence()), "不是漏洞", true),
                "证据完整的否定结论可作为终局落库");
    }

    @Test
    void guardOnDoesNotForceReviewForPositiveConclusion() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "确认存在漏洞", true));
    }

    @Test
    void guardOffDisablesForceReview() {
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(incompleteEvidence()), "不是漏洞", false),
                "护栏显式关闭时不禁（kill switch 语义保留）");
    }

    @Test
    void missingEvidenceCountsAsIncomplete() {
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                context(null), "false positive", true),
                "证据缺失同样触发护栏");
    }

    @Test
    void configDefaultsKeepGuardEnabled() throws Exception {
        Path mainProps = Paths.get("src/main/resources/application.properties");
        String main = new String(Files.readAllBytes(mainProps), StandardCharsets.UTF_8);
        assertTrue(main.contains("ai.audit.evidence-guard-enabled=true"),
                "主配置护栏默认必须开启");

        Path dockerProps = Paths.get("src/main/resources/application-docker.properties");
        String docker = new String(Files.readAllBytes(dockerProps), StandardCharsets.UTF_8);
        assertTrue(docker.contains("${AI_AUDIT_EVIDENCE_GUARD_ENABLED:true}"),
                "docker profile 护栏默认必须开启（env 未设时）");
    }
}
