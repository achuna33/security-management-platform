package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 源 API 证据管道（sourceRequired 闸门的数据面）：逐跳 addSourceApiEvidence →
 * recordTrace 聚合成 ChainTraceSummary 并集 → TaintTrackingReport.lookupSourceApiEvidence。
 * 无轨迹返回 null（闸门放行），有轨迹无源返回空集（闸门滤除）——两种口径必须分开。
 */
class TaintTrackingReportSourceEvidenceTest {

    @Test
    void evidenceUnionAggregatesAcrossChainsAndHops() {
        Long ruleId = 9L;
        String key = "com.x.Svc.call";

        ChainTrace chain1 = new ChainTrace(ruleId, key, 3);
        chain1.setVerdict(FindingVerdict.PROVEN);
        chain1.addSourceApiEvidence(new LinkedHashSet<String>(Arrays.asList(
                "@RequestParam", "MultipartFile.getOriginalFilename")));
        chain1.addSourceApiEvidence(new LinkedHashSet<String>(Arrays.asList(
                "ZipEntry.getName", "ZipInputStream.getNextEntry")));

        ChainTrace chain2 = new ChainTrace(ruleId, key, 2);
        chain2.setVerdict(FindingVerdict.SANITIZED);
        chain2.addSourceApiEvidence(new LinkedHashSet<String>(Arrays.asList("getHeader")));

        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new HashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        TaintTrackingReport.recordTrace(summaries, chain1);
        TaintTrackingReport.recordTrace(summaries, chain2);

        Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        Map<String, Boolean> legacy = new HashMap<String, Boolean>();
        Map<String, String> reasons = new HashMap<String, String>();
        TaintTrackingReport report = new TaintTrackingReport(
                legacy, verdicts, reasons, summaries, null);

        assertEquals(new LinkedHashSet<String>(Arrays.asList(
                "@RequestParam", "MultipartFile.getOriginalFilename",
                "ZipEntry.getName", "ZipInputStream.getNextEntry", "getHeader")),
                report.lookupSourceApiEvidence(ruleId, Collections.singletonList(key)));
    }

    @Test
    void missingTraceReturnsNullButTraceWithoutSourceReturnsEmpty() {
        Long ruleId = 9L;
        String key = "com.x.Svc.call";

        ChainTrace trace = new ChainTrace(ruleId, key, 2);
        trace.setVerdict(FindingVerdict.PROVEN); // 有轨迹，但没识别出任何源 API
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new HashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        TaintTrackingReport.recordTrace(summaries, trace);
        TaintTrackingReport reportWithTrace = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<String, FindingVerdict>(),
                new HashMap<String, String>(), summaries, null);
        assertTrue(reportWithTrace.lookupSourceApiEvidence(ruleId, Collections.singletonList(key)).isEmpty());

        // 无轨迹（fromLegacy 形态）：null——证据缺失≠源不匹配
        TaintTrackingReport reportWithoutTrace = TaintTrackingReport.fromLegacy(
                new HashMap<String, Boolean>());
        assertNull(reportWithoutTrace.lookupSourceApiEvidence(ruleId, Collections.singletonList(key)));
    }

    @Test
    void chainSnapshotCarriesEvidenceIntoEvidenceJson() {
        ChainTrace trace = new ChainTrace(9L, "k", 2);
        trace.setVerdict(FindingVerdict.PROVEN);
        trace.addSourceApiEvidence(new LinkedHashSet<String>(Arrays.asList("ZipEntry.getName")));
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new HashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        TaintTrackingReport.recordTrace(summaries, trace);

        Map<String, Object> map = summaries.values().iterator().next()
                .getChainSnapshots().get(0).toMap();
        assertEquals(Collections.singleton("ZipEntry.getName"), map.get("sourceApiEvidence"));
        assertTrue(map.get("sourceCategories") == null
                || ((java.util.List<?>) map.get("sourceCategories")).isEmpty());
    }
}
