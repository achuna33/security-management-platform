package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityAiBridgeService;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeStore;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementSession;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementTokenService;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HitDefectAuditOrchestratorCandidateTest {

    @Test
    void confidenceThresholdControlsBatchAdmission() {
        // 可信度口径：贯通确认=1.0、Web 入口无传播=0.5、ASSUMED 入口无传播=0.3、无污点数据=null(按 0.5 判定)
        VulnerabilityDTO proven = vulnerability(1L, true, "injection");
        proven.setConfidenceScore(1.0D);
        VulnerabilityDTO webEntryNoPropagation = vulnerability(2L, false, "xss");
        webEntryNoPropagation.setConfidenceScore(0.5D);
        VulnerabilityDTO assumedEntryNoPropagation = vulnerability(3L, false, "path_traversal");
        assumedEntryNoPropagation.setConfidenceScore(0.3D);
        VulnerabilityDTO legacyNoTaintData = vulnerability(4L, false, "sql_injection");
        // confidenceScore 保持 null
        List<VulnerabilityDTO> findings = Arrays.asList(proven, webEntryNoPropagation,
                assumedEntryNoPropagation, legacyNoTaintData);

        // 默认阈值 0.5（Web 入口基准可信度）：1.0 / 0.5 / null(→0.5) 入选，0.3 被拦
        List<VulnerabilityDTO> defaultScope = HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), false, false);
        assertEquals(Arrays.asList(1L, 2L, 4L), ids(defaultScope));

        // 阈值 0.8：只留高可信度
        List<VulnerabilityDTO> strictScope = HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.8D, AiAuditScopeFilter.inactive(), false, false);
        assertEquals(Collections.singletonList(1L), ids(strictScope));

        // 阈值 1.0：只留贯通确认（100%）
        List<VulnerabilityDTO> provenOnly = HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 1.0D, AiAuditScopeFilter.inactive(), false, false);
        assertEquals(Collections.singletonList(1L), ids(provenOnly));
    }

    @Test
    void hitBooleanNoLongerBypassesTheConfidenceGate() {
        // hit=true 旁路机制已取消：无污点数据(hit=true, confidence=null→0.5)在阈值 0.8 下不入选
        VulnerabilityDTO hitWithoutTaint = vulnerability(5L, true, "injection");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(hitWithoutTaint), Collections.emptySet(), 0.8D,
                AiAuditScopeFilter.inactive(), false, false);

        assertTrue(selected.isEmpty());
    }

    @Test
    void explicitSelectionStillAllowsALowConfidenceFinding() {
        VulnerabilityDTO lowConfidence = vulnerability(2L, false, "xss");
        lowConfidence.setConfidenceScore(0.3D);

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(lowConfidence),
                new HashSet<>(Collections.singletonList(2L)),
                0.9D,
                AiAuditScopeFilter.inactive(),
                false,
                false);

        assertEquals(Collections.singletonList(2L), ids(selected));
    }

    @Test
    void scaFindingsRemainEligibleBelowThreshold() {
        VulnerabilityDTO sca = vulnerability(
                3L, null, ComponentVulnerabilityAiBridgeService.SCA_VULN_TYPE);

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(sca), Collections.emptySet(), 0.9D,
                AiAuditScopeFilter.inactive(), false, false);

        assertEquals(Collections.singletonList(3L), ids(selected));
    }

    // ── TODO-222：秘密范式（硬编码凭证族）批量准入旁路 ──

    @Test
    void 秘密范式显式CANDIDATE_低于阈值仍进批量() {
        // 制品检测器硬编码告警形态：单节点链、无 confidenceScore、verdict=CANDIDATE（静态刻度 0.45）
        VulnerabilityDTO hardcoded = vulnerability(31L, Boolean.TRUE, "HARDCODED_CREDENTIALS");
        hardcoded.setProofStatus("CANDIDATE");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(hardcoded), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.inactive(), false, false);

        assertEquals(Collections.singletonList(31L), ids(selected), "秘密范式 CANDIDATE 告警应放行进入批量");
    }

    @Test
    void 污点型CANDIDATE_仍被默认阈值拦截_回归() {
        // 控制范式（WEAK_PASSWORD 等）已改走 isControlParadigmCandidate 旁路，见下方用例；
        // 污点型仍按置信度阈值准入：CANDIDATE(0.45) < 默认阈值 0.5，被拦
        VulnerabilityDTO sqli = vulnerability(33L, Boolean.TRUE, "SQL_INJECTION");
        sqli.setProofStatus("CANDIDATE");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(sqli), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.inactive(), false, false);

        assertTrue(selected.isEmpty(), "污点型的 CANDIDATE(0.45) 仍应被默认阈值 0.5 拦截");
    }

    @Test
    void 秘密范式否定与存疑verdict_不放行() {
        VulnerabilityDTO sanitized = vulnerability(34L, Boolean.FALSE, "HARDCODED_CREDENTIALS");
        sanitized.setProofStatus("SANITIZED");
        VulnerabilityDTO inconclusive = vulnerability(35L, null, "HARDCODED_SECRET");
        inconclusive.setProofStatus("INCONCLUSIVE");
        // 无显式 verdict（null→按 0.5 兜底走原逻辑，非旁路）：阈值 0.8 下应被拦
        VulnerabilityDTO noVerdict = vulnerability(36L, null, "HARDCODED_CREDENTIALS");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Arrays.asList(sanitized, inconclusive, noVerdict), Collections.emptySet(), 0.8D,
                AiAuditScopeFilter.inactive(), false, false);

        assertTrue(selected.isEmpty(), "SANITIZED/INCONCLUSIVE/无 verdict 的秘密范式告警不享受旁路");
    }

    @Test
    void 秘密范式有置信度分数_走原逻辑不受旁路影响() {
        // 有 confidenceScore（如 Java 深引擎多跳链产出）时旁路不介入：0.3 < 0.5 被拦
        VulnerabilityDTO scored = vulnerability(37L, Boolean.TRUE, "HARDCODED_CREDENTIALS");
        scored.setProofStatus("CANDIDATE");
        scored.setConfidenceScore(0.3D);

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(scored), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.inactive(), false, false);

        assertTrue(selected.isEmpty(), "有 confidenceScore 的走原置信度逻辑");
    }

    @Test
    void 秘密范式落库兜底分数_仍享受旁路() {
        // 主落库入口 ConfidenceScoreDefaults.applyBeforePersist 对缺失分数按 verdict 查表补齐
        // （CANDIDATE→0.45），读回时 confidenceScore 恒非空——只判 null 会让旁路永不生效
        VulnerabilityDTO filledByFramework = vulnerability(38L, Boolean.TRUE, "HARDCODED_CREDENTIALS");
        filledByFramework.setProofStatus("CANDIDATE");
        filledByFramework.setConfidenceScore(0.45D);

        assertEquals(Collections.singletonList(38L), ids(HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(filledByFramework), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.inactive(), false, false)), "兜底刻度等同「无显式分数」，旁路应生效");
    }

    // ── 控制范式（越权/鉴权绕过等）批量准入旁路 ──

    @Test
    void 控制范式SAST候选_低于阈值仍进批量() {
        // 控制缺失型没有 sink，污点三段论结构性不适用——verdict/confidence 只是落库兜底刻度，
        // 不构成「不值得审」的依据；判定语义在 AI 侧，一律准入（污点型同分仍被拦）
        VulnerabilityDTO idor = candidate(51L, "IDOR");
        VulnerabilityDTO authBypass = candidate(52L, "AUTH_BYPASS");
        VulnerabilityDTO weakPassword = candidate(53L, "WEAK_PASSWORD");
        VulnerabilityDTO sqli = candidate(54L, "SQL_INJECTION");
        List<VulnerabilityDTO> findings = Arrays.asList(idor, authBypass, weakPassword, sqli);

        assertEquals(Arrays.asList(51L, 52L, 53L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), false, false)));

        // 阈值调到顶也不受影响：旁路不看置信度
        assertEquals(Arrays.asList(51L, 52L, 53L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 1.0D, AiAuditScopeFilter.inactive(), false, false)));
    }

    @Test
    void 控制范式旁路_仍受skipAudited与高级范围过滤约束() {
        VulnerabilityDTO audited = candidate(61L, "IDOR");
        audited.setAiAuditConclusion("不是漏洞！");
        VulnerabilityDTO pending = candidate(62L, "AUTH_BYPASS");
        List<VulnerabilityDTO> findings = Arrays.asList(audited, pending);

        // skipAudited：已有结论的不重复进增量批次；force 时才重审
        assertEquals(Collections.singletonList(62L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), true, false)));
        assertEquals(Arrays.asList(61L, 62L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), true, true)));

        // 高级范围过滤是项目的显式选择，旁路不得越过
        ProjectConfigDTO sqlOnly = new ProjectConfigDTO();
        sqlOnly.setAiAuditFilterVulnTypes("SQL_INJECTION");
        assertTrue(HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(pending), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(sqlOnly), false, false).isEmpty(),
                "类型白名单未包含控制范式时，批量范围仍应被收窄");
    }

    @Test
    void 巡检来源的控制范式行_不走SAST候选旁路() {
        // 巡检/合并来源的行自身已带 Agent 结论，不属于「待鉴别的 SAST 候选」
        VulnerabilityDTO patrolIdor = candidate(71L, "IDOR");
        patrolIdor.setDiscoverySource("LLM");
        patrolIdor.setConfidenceScore(0.3D);

        assertTrue(HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(patrolIdor), Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.inactive(), false, false).isEmpty());
    }

    @Test
    void scopeFilterNarrowsBatchAdmissionOnly() {
        // 高级范围过滤（类型/等级并集 + Web 输入源）：未配置全放行；仅约束批量范围，显式点名旁路
        ProjectConfigDTO empty = new ProjectConfigDTO();
        assertFalse(AiAuditScopeFilter.fromConfig(empty).isActive());
        assertFalse(AiAuditScopeFilter.fromConfig(null).isActive());

        VulnerabilityDTO sqlHighWeb = vulnerability(31L, true, "SQL_INJECTION");
        sqlHighWeb.setSeverity("high");
        sqlHighWeb.setConfidenceScore(1.0D);
        sqlHighWeb.setInputSourceMark("WEB");
        VulnerabilityDTO sqlMediumRpc = vulnerability(32L, true, "SQL_INJECTION");
        sqlMediumRpc.setSeverity("MEDIUM");
        sqlMediumRpc.setConfidenceScore(1.0D);
        sqlMediumRpc.setInputSourceMark("RPC");
        VulnerabilityDTO xssHighWeb = vulnerability(33L, true, "XSS");
        xssHighWeb.setSeverity("HIGH");
        xssHighWeb.setConfidenceScore(1.0D);
        xssHighWeb.setInputSourceMark("WEB");
        VulnerabilityDTO sqlHighNoMark = vulnerability(34L, true, "SQL_INJECTION");
        sqlHighNoMark.setSeverity("HIGH");
        sqlHighNoMark.setConfidenceScore(1.0D);
        // inputSourceMark 保持 null（无证据）——按非 WEB 处理
        List<VulnerabilityDTO> findings = Arrays.asList(sqlHighWeb, sqlMediumRpc, xssHighWeb, sqlHighNoMark);

        // scopeFilter 传 null（防御）：等同未配置，全放行
        assertEquals(4, HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D, null, false, false).size());

        // 仅等级白名单（台账 severity 大小写混杂，匹配忽略大小写）：HIGH/CRITICAL → 31/33/34，MEDIUM 被拦
        ProjectConfigDTO severityOnly = new ProjectConfigDTO();
        severityOnly.setAiAuditFilterSeverities("high,CRITICAL");
        assertEquals(Arrays.asList(31L, 33L, 34L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(severityOnly), false, false)));

        // 仅类型白名单：SQL_INJECTION 全部等级（31/32/34）入选
        ProjectConfigDTO typesOnly = new ProjectConfigDTO();
        typesOnly.setAiAuditFilterVulnTypes("sql_injection");
        assertEquals(Arrays.asList(31L, 32L, 34L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(typesOnly), false, false)));

        // 类型 + 等级范围相加（并集）：XSS 类型 ∪ HIGH/CRITICAL 等级 = 33 ∪ (31,33,34) → 31/33/34
        typesOnly.setAiAuditFilterVulnTypes("XSS");
        typesOnly.setAiAuditFilterSeverities("high,CRITICAL");
        assertEquals(Arrays.asList(31L, 33L, 34L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(typesOnly), false, false)));

        // 并集之上叠加仅 Web 输入源：null 标记（非 WEB）的 34 被拦
        typesOnly.setAiAuditFilterWebSource("ONLY_WEB");
        assertEquals(Arrays.asList(31L, 33L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(typesOnly), false, false)));

        // 仅非 Web 输入源（独立配置）：RPC 与 null 标记放行
        ProjectConfigDTO excludeWeb = new ProjectConfigDTO();
        excludeWeb.setAiAuditFilterWebSource("EXCLUDE_WEB");
        assertEquals(Arrays.asList(32L, 34L), ids(HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), 0.5D,
                AiAuditScopeFilter.fromConfig(excludeWeb), false, false)));

        // 显式点名（手动勾选）旁路高级过滤：低可信度 + 不匹配任何过滤维度仍可进
        VulnerabilityDTO lowConfXss = vulnerability(33L, false, "XSS");
        lowConfXss.setConfidenceScore(0.3D);
        lowConfXss.setSeverity("LOW");
        ProjectConfigDTO strict = new ProjectConfigDTO();
        strict.setAiAuditFilterVulnTypes("SQL_INJECTION");
        strict.setAiAuditFilterSeverities("CRITICAL");
        strict.setAiAuditFilterWebSource("ONLY_WEB");
        assertEquals(Collections.singletonList(33L), ids(HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(lowConfXss),
                new HashSet<>(Collections.singletonList(33L)),
                0.9D, AiAuditScopeFilter.fromConfig(strict), false, false)));
    }

    @Test
    void scopeFilterNormalizesConfiguredValues() {
        // 归一化：类型/等级统一大写、去重；等级非法值剔除；Web 模式非法回退不过滤
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditFilterVulnTypes(" SQL_INJECTION ,xss,, XSS ");
        config.setAiAuditFilterSeverities(" high , low , BOGUS ,,HIGH ");
        config.setAiAuditFilterWebSource("EVERYTHING");
        AiAuditScopeFilter filter = AiAuditScopeFilter.fromConfig(config);

        // 仅 Web 维度过滤依赖运行时派生的 inputSourceMark：调用方据此决定是否做证据富化；
        // 类型/等级来自落库列，无需富化（未配置与类型/等级-only 时为 false）
        assertFalse(AiAuditScopeFilter.inactive().needsInputSourceMark());
        assertFalse(filter.needsInputSourceMark());
        ProjectConfigDTO webOnly = new ProjectConfigDTO();
        webOnly.setAiAuditFilterWebSource("ONLY_WEB");
        assertTrue(AiAuditScopeFilter.fromConfig(webOnly).needsInputSourceMark());
        webOnly.setAiAuditFilterVulnTypes("XSS");
        assertTrue(AiAuditScopeFilter.fromConfig(webOnly).needsInputSourceMark());

        assertTrue(filter.isActive());
        assertTrue(filter.describe().contains("SQL_INJECTION"));
        assertTrue(filter.describe().contains("XSS"));
        assertTrue(filter.describe().contains("HIGH"));
        assertTrue(filter.describe().contains("LOW"));
        assertFalse(filter.describe().contains("BOGUS"));
        assertFalse(filter.describe().contains("EVERYTHING"));

        // 并集语义：SQL 注入·中 —— 类型维度命中即通过（等级不在白名单不影响）
        VulnerabilityDTO sqlMedium = vulnerability(41L, true, "SQL_INJECTION");
        sqlMedium.setSeverity("MEDIUM");
        sqlMedium.setConfidenceScore(1.0D);
        assertTrue(filter.matches(sqlMedium));
        // XSS·中 —— 类型命中，通过
        VulnerabilityDTO xssMedium = vulnerability(42L, true, "xss");
        xssMedium.setSeverity("MEDIUM");
        xssMedium.setConfidenceScore(1.0D);
        assertTrue(filter.matches(xssMedium));
        // COMMAND_INJECTION·中 —— 类型与等级均未命中，被拦
        VulnerabilityDTO commandMedium = vulnerability(43L, true, "COMMAND_INJECTION");
        commandMedium.setSeverity("MEDIUM");
        commandMedium.setConfidenceScore(1.0D);
        assertFalse(filter.matches(commandMedium));
        // COMMAND_INJECTION·low —— 等级维度命中（忽略大小写），通过
        VulnerabilityDTO commandLow = vulnerability(44L, true, "COMMAND_INJECTION");
        commandLow.setSeverity("low");
        commandLow.setConfidenceScore(1.0D);
        assertTrue(filter.matches(commandLow));
    }

    @Test
    void verdictWithoutScoreUsesTheUnifiedStaticScale() {
        // 跑过污点追踪（有 proofStatus）但分数缺失：按全系统唯一静态刻度分档
        // （2026-09-05 整改：与落库兜底同刻度——PROVEN 0.95 / CANDIDATE 0.45 / INCONCLUSIVE 0.3 /
        //  否定性判定 0.4；未跑污点仍 0.5 兜底）
        VulnerabilityDTO provenNoScore = vulnerability(11L, true, "injection");
        provenNoScore.setProofStatus("PROVEN");
        VulnerabilityDTO candidateNoScore = vulnerability(12L, null, "injection");
        candidateNoScore.setProofStatus("CANDIDATE");
        VulnerabilityDTO inconclusiveNoScore = vulnerability(13L, null, "injection");
        inconclusiveNoScore.setProofStatus("INCONCLUSIVE");
        VulnerabilityDTO sanitizedNoScore = vulnerability(14L, false, "injection");
        sanitizedNoScore.setProofStatus("SANITIZED");
        VulnerabilityDTO notReachableNoScore = vulnerability(15L, false, "injection");
        notReachableNoScore.setProofStatus("NOT_REACHABLE");
        VulnerabilityDTO neverTracked = vulnerability(16L, null, "injection");

        assertEquals(0.95D, HitDefectAuditOrchestrator.effectiveAuditConfidence(provenNoScore));
        assertEquals(0.45D, HitDefectAuditOrchestrator.effectiveAuditConfidence(candidateNoScore));
        assertEquals(0.3D, HitDefectAuditOrchestrator.effectiveAuditConfidence(inconclusiveNoScore));
        assertEquals(0.4D, HitDefectAuditOrchestrator.effectiveAuditConfidence(sanitizedNoScore));
        assertEquals(0.4D, HitDefectAuditOrchestrator.effectiveAuditConfidence(notReachableNoScore));
        // 未跑污点：仍按 0.5 兜底
        assertEquals(0.5D, HitDefectAuditOrchestrator.effectiveAuditConfidence(neverTracked));
        assertEquals(0.5D, HitDefectAuditOrchestrator.effectiveAuditConfidence(null));

        // 阈值 0.5 批量准入结论不变：proven 与未追踪者入选，降级/否定结论被拦
        List<VulnerabilityDTO> all = Arrays.asList(provenNoScore, candidateNoScore,
                inconclusiveNoScore, sanitizedNoScore, notReachableNoScore, neverTracked);
        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                all, Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), false, false);
        assertEquals(Arrays.asList(11L, 16L), ids(selected));
    }

    @Test
    void workerEmittedScaleMatchesDefaultAiAuditGate() {
        VulnerabilityDTO provenTraced = vulnerability(21L, true, "injection");
        provenTraced.setConfidenceScore(1.0D);
        provenTraced.setProofStatus("PROVEN");
        VulnerabilityDTO candidate = vulnerability(22L, null, "injection");
        candidate.setConfidenceScore(0.45D);
        candidate.setProofStatus("CANDIDATE");
        VulnerabilityDTO sanitized = vulnerability(23L, false, "injection");
        sanitized.setConfidenceScore(0.40D);
        sanitized.setProofStatus("SANITIZED");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Arrays.asList(provenTraced, candidate, sanitized),
                Collections.emptySet(), 0.5D, AiAuditScopeFilter.inactive(), false, false);
        assertEquals(Collections.singletonList(21L), ids(selected));
    }

    @Test
    void incompleteEvidenceCannotPersistANegativeConclusion() {
        CallChainAuditContext incomplete = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.unavailable("INCONCLUSIVE", "CALL_TARGET_UNRESOLVED"))
                .build();
        AuditEvidenceContext completeEvidence = AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(true)
                .proofStatus("NOT_REACHABLE")
                .build();
        CallChainAuditContext complete = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence)
                .build();

        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(incomplete, "不是漏洞！"));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                incomplete, "不是漏洞！", false));
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                incomplete, "不是漏洞！", true));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(incomplete, "存在漏洞！"));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(complete, "不是漏洞！"));

        CallChainAuditContext missingCode = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence)
                .missingCode(true)
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(missingCode, "不是漏洞！"));
    }

    @Test
    void nonTerminalConclusionIsForcedToNeedsReviewBeforePersist() {
        // 「还不确定」是补码中间态，不得作为最终结论落库
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "还不确定～", false));
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "uncertain", false));
        // 完全无法解析出结论
        assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.forcedReviewReason(null, null, false));
        assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "  ", false));
        // 终局三值放行，走归一而非强制改写
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "存在漏洞！", false));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "不是漏洞！", false));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "需要人工复核", false));
        // 证据护栏优先于终局判定：否定结论 + 证据缺失时强制人工复核
        CallChainAuditContext incomplete = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.unavailable("INCONCLUSIVE", "CALL_TARGET_UNRESOLVED"))
                .build();
        // 三档分桶（2026-11-01）：无 frames（零调用方上下文）→ 需补数据桶
        assertEquals("TAINT_SOURCE_NOT_DISCOVERED",
                HitDefectAuditOrchestrator.forcedReviewReason(incomplete, "不是漏洞！", true));
        // frames>1（sink 之外还有调用方/上游帧）→ 需补链路桶
        CallChainAuditContext withCallerFrames = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.unavailable("INCONCLUSIVE", "CALL_TARGET_UNRESOLVED"))
                .frames(java.util.Arrays.asList(
                        CallChainFrame.builder().logicalSignature("com.foo.Bar.baz(I)V").build(),
                        CallChainFrame.builder().logicalSignature("com.foo.Web.handle(Ljakarta/servlet/http/HttpServletRequest;)V").build()))
                .build();
        assertEquals("TAINT_SOURCE_UNCONFIRMABLE,CODE_EXTENT_UNPROVEN,CODE_DELIVERY_UNPROVEN",
                HitDefectAuditOrchestrator.forcedReviewReason(withCallerFrames, "不是漏洞！", true));
    }

    @Test
    void workflowControlEventsDoNotPolluteTheStructuredModelAnswer() {
        String json = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"processing\"}";

        assertEquals(null, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "node_finished", null, "false", json));
        assertEquals(null, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json, json, json));
        assertEquals("!", HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json + "!", json + "!", json));
        assertEquals(json, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json, json, ""));
    }

    @Test
    void supplementHttpTokenIsNeverRegistered() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store);
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                9L, 99L, 1L, null, CallChainAuditContext.builder().defectId(99L).build(), null, inputs);

        assertEquals(null, session);
        assertFalse(inputs.containsKey("audit_token"));
        assertFalse(inputs.containsKey("project_id"));
        assertFalse(inputs.containsKey("defect_id"));
    }

    @Test
    void filterSupplementedFramesDropsAlreadySupplementedOnes() {
        CallChainFrame kept = frame("com.example.Foo.a()V");
        CallChainFrame droppedByLogical = frame("com.example.Bar.b()V");
        CallChainFrame droppedByNormalized = frame("com.example.Baz.c()V", "com.example.Baz$c()V");

        List<CallChainFrame> batch = Arrays.asList(kept, droppedByLogical, droppedByNormalized);
        Set<String> supplemented = new HashSet<>(Arrays.asList(
                "com.example.Bar.b()V", "com.example.Baz$c()V"));

        List<CallChainFrame> pending = HitDefectAuditOrchestrator.filterSupplementedFrames(batch, supplemented);
        assertEquals(Collections.singletonList(kept), pending);

        // 全部已补码 → 空批（分段循环据此跳过该批，不再重复发送）
        Set<String> all = new HashSet<>(Arrays.asList(
                "com.example.Foo.a()V", "com.example.Bar.b()V", "com.example.Baz$c()V"));
        assertTrue(HitDefectAuditOrchestrator.filterSupplementedFrames(batch, all).isEmpty());
        // 无补码记录 → 原样返回
        assertEquals(batch, HitDefectAuditOrchestrator.filterSupplementedFrames(batch, null));
    }

    @Test
    void seedingMarksOnlyFramesWithVisibleMethodBlocksAsProvided() {
        CallChainFrame withCode = frame("com.example.Foo.a()V");
        ReflectionTestUtils.setField(withCode, "methodBlock", "public void a() {}");
        CallChainFrame withoutCode = frame("com.example.Bar.b()V");
        CallChainFrame normalizedOnly = frame("com.example.Baz.c()V", "com.example.Baz$c()V");
        ReflectionTestUtils.setField(normalizedOnly, "methodBlock", "void c() {}");

        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(Collections.singletonList(withCode))
                .relatedFrames(Arrays.asList(withoutCode, normalizedOnly))
                .build();
        Set<String> seeds = new HashSet<>();

        HitDefectAuditOrchestrator.seedAlreadyProvidedFrameSignatures(ctx, seeds);

        // 有方法体的帧按逻辑签名+规范化签名登记；无代码帧不登记（模型仍可按需索要）
        assertEquals(new HashSet<>(Arrays.asList("com.example.Foo.a()V",
                "com.example.Baz.c()V", "com.example.Baz$c()V")), seeds);
    }

    @Test
    void duplicateRequestGuidanceIsRecognizedAsGuidanceOnly() {
        assertTrue(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                com.codeaudit.code_audit_backend.config.AuditPromptDefaults.DUPLICATE_REQUESTED_METHODS_GUIDANCE));
        assertTrue(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                "【你请求的方法此前已提供过完整代码（略）】"));
        assertFalse(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                "### 补充方法实现: com.example.Foo.a()V\n```java\nvoid a() {}\n```"));
        assertFalse(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(""));
    }

    @Test
    void sessionSeedsAreSharedWithSupplementRuntime() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store);
        AuditSupplementSession session = store.register(
                9L, 99L, 1L, CallChainAuditContext.builder().defectId(99L).build(), null);

        Set<String> seeds = new HashSet<>(Collections.singletonList("com.example.Foo.a()V"));
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(session, seeds);

        assertTrue(session.getSupplementedSignatures().contains("com.example.Foo.a()V"));
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(null, seeds);
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(session, null);

        ReflectionTestUtils.invokeMethod(orchestrator, "removeSupplementSession", session);
    }

    @Test
    void pathScopeMatchesByPathIdFirstThenKeyHash() {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(7L);
        path.setPathKeyHash("abc123");

        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, 7L, null));
        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, 7L, "other"));
        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, null, "abc123"));
        // pathId 未命中时不回退 hash；hash 不匹配/为空不放行
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, 8L, "abc123"));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, "nope"));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, " "));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, null));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(null, 7L, "abc123"));
    }

    @Test
    void rateLimitRetryUsesExponentialBackoffWithCap() {
        // base=20s：20s / 40s / 80s，第 4 次封顶 120s（20*2^3=160 → 120）
        assertEquals(20_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(1, 20));
        assertEquals(40_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(2, 20));
        assertEquals(80_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(3, 20));
        assertEquals(120_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(4, 20));
        assertEquals(120_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(9, 20));
        // base<=0 兜底为 1s
        assertEquals(1_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(1, 0));
    }

    private static CallChainFrame frame(String logicalSignature) {
        return frame(logicalSignature, null);
    }

    private static CallChainFrame frame(String logicalSignature, String normalizedSignature) {
        return CallChainFrame.builder()
                .logicalSignature(logicalSignature)
                .normalizedSignature(normalizedSignature)
                .build();
    }

    private VulnerabilityDTO vulnerability(Long id, Boolean hit, String type) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(id);
        vulnerability.setHit(hit);
        vulnerability.setType(type);
        return vulnerability;
    }

    /** 落库兜底形态的候选：verdict=CANDIDATE、confidence=静态刻度 0.45（低于默认阈值）。 */
    private VulnerabilityDTO candidate(Long id, String type) {
        VulnerabilityDTO vulnerability = vulnerability(id, Boolean.TRUE, type);
        vulnerability.setProofStatus("CANDIDATE");
        vulnerability.setConfidenceScore(0.45D);
        return vulnerability;
    }

    // ── 2026-12-17：批次候选源与台账同范围（项目配置引擎的最近一次成功扫描任务） ──

    @Test
    void 候选源跟随项目配置引擎_不落到别的引擎任务上() {
        // 多引擎项目（PHP 主引擎 + Node 扇出，扇出任务晚 5 秒结束）：不带引擎会解析到扇出任务，
        // 全量重审只审得到扇出任务的行——与台账 / 报告 / 复盘同一口径后才对
        VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine("php_sast");
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L, AnalysisEngineCodes.PHP_SAST))
                .thenReturn(Arrays.asList(vulnerability(162686L, Boolean.TRUE, "SQL_INJECTION")));

        List<VulnerabilityDTO> rows = orchestrator(vulnerabilityService, projectConfigService).loadCandidateSource(64L);

        assertEquals(Collections.singletonList(162686L), ids(rows));
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(64L);
    }

    @Test
    void 候选源_引擎口径下没有行时回退到不带引擎() {
        VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenReturn(new ProjectConfigDTO());
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L, AnalysisEngineCodes.INTERNAL))
                .thenReturn(new java.util.ArrayList<VulnerabilityDTO>());
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L))
                .thenReturn(Arrays.asList(vulnerability(7L, Boolean.TRUE, "xss")));

        assertEquals(Collections.singletonList(7L),
                ids(orchestrator(vulnerabilityService, projectConfigService).loadCandidateSource(64L)));
    }

    @Test
    void 点名的缺陷不在候选源里的要按ID直取_挂起续跑与显式点名都补_常规批次不补() {
        Set<Long> none = Collections.emptySet();
        Set<Long> named = new HashSet<>(Collections.singletonList(162692L));

        assertFalse(HitDefectAuditOrchestrator.needsNamedDefectFallback(
                HitDefectAuditOptions.builder().build(), none), "不点名的常规批次保持候选源口径");
        assertTrue(HitDefectAuditOrchestrator.needsNamedDefectFallback(
                HitDefectAuditOptions.builder().build(), named), "显式点名：被遮蔽的行点名也应可审");
        assertTrue(HitDefectAuditOrchestrator.needsNamedDefectFallback(
                HitDefectAuditOptions.builder().pausedPathsOnly(true).build(), none), "挂起续跑：点名的挂起缺陷可能已不在候选源里");
    }

    @Test
    void 被互斥跳过的缺陷不登记进计划() {
        // 2026-12-17 项目 64：被互斥跳过的点名审计把它的缺陷并进了批次的计划，留下没人负责的未完成单元，
        // 批次两个目标都审成功仍被判 PLAN_GATE_FAILED
        VulnerabilityDTO heldByAnotherAudit = vulnerability(162693L, Boolean.FALSE, "xss");
        VulnerabilityDTO mine = vulnerability(162686L, Boolean.FALSE, "sql");
        List<VulnerabilityDTO> candidates = Arrays.asList(heldByAnotherAudit, mine);

        assertEquals(Collections.singletonList(mine), HitDefectAuditOrchestrator.planRegistrationCandidates(
                candidates, new HashSet<>(Collections.singletonList(162693L))));
        org.junit.jupiter.api.Assertions.assertSame(candidates, HitDefectAuditOrchestrator.planRegistrationCandidates(
                candidates, Collections.<Long>emptySet()), "没有互斥跳过时原样返回");
        org.junit.jupiter.api.Assertions.assertSame(candidates,
                HitDefectAuditOrchestrator.planRegistrationCandidates(candidates, null));
    }

    private List<Long> ids(List<VulnerabilityDTO> findings) {
        java.util.ArrayList<Long> ids = new java.util.ArrayList<>();
        for (VulnerabilityDTO finding : findings) {
            ids.add(finding.getId());
        }
        return ids;
    }

    private static AuditSupplementRuntimeStore runtimeStore() {
        AuditSupplementTokenService tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "orchestrator-test-secret");
        return new AuditSupplementRuntimeStore(tokenService);
    }

    /** 只装候选源取数要用的两个服务，其余依赖留空。 */
    private static HitDefectAuditOrchestrator orchestrator(VulnerabilityService vulnerabilityService,
                                                           ProjectConfigService projectConfigService) {
        return new HitDefectAuditOrchestrator(
                vulnerabilityService, projectConfigService,
                null, null, null, null, null, null, null, null, runtimeStore(),
                null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
    }

    private static HitDefectAuditOrchestrator orchestrator(AuditSupplementRuntimeStore store) {
        return new HitDefectAuditOrchestrator(
                null, null, null, null, null, null, null, null, null, null, store, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
    }
}
