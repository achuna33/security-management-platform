package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * AVUL 编号回退匹配的标题解析：带行号格式（":L{line}"）必须剥离后缀，
 * 否则 evidenceJsonContaining 搜不到证据 JSON 中的方法名（AVUL-SAST-00011062 排查结论）。
 */
class TaintTraceQueryServiceTest {

    @Test
    void plainTitleKeepsMethodName() {
        assertEquals("uploadAdminHeadImage",
                TaintTraceQueryService.extractMethodNameFromTitle(
                        "AccountController.uploadAdminHeadImage.任意文件读取"));
    }

    @Test
    void lineSuffixIsStripped() {
        assertEquals("select",
                TaintTraceQueryService.extractMethodNameFromTitle("xml.select:L74.SQL_INJECTION"));
        assertEquals("selectMoreList",
                TaintTraceQueryService.extractMethodNameFromTitle("xml.selectMoreList:L134.SQL_INJECTION"));
        assertEquals("doPost",
                TaintTraceQueryService.extractMethodNameFromTitle(
                        "BenchmarkTest00174.doPost:L63.COMMAND_INJECTION"));
    }

    @Test
    void malformedTitlesReturnNull() {
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle(null));
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle("  "));
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle("OnlyClassPart"));
        // 前导空段被 split 丢弃，第二段仍是方法名——合法输入，返回方法名
        assertEquals("missingMethod",
                TaintTraceQueryService.extractMethodNameFromTitle(".missingMethod.任意文件读取"));
    }

    @Test
    void classTokenParsing() {
        assertEquals("BenchmarkTest00021",
                TaintTraceQueryService.extractClassTokenFromTitle("BenchmarkTest00021.doGet.注入漏洞"));
        assertEquals("AccountController",
                TaintTraceQueryService.extractClassTokenFromTitle(
                        "AccountController.uploadAdminHeadImage.任意文件读取"));
        assertNull(TaintTraceQueryService.extractClassTokenFromTitle(null));
        // "xml" 这类泛化 token 过滤效果等同不过滤（证据 JSON 普遍包含），但保留返回不破坏 XML 标题的回退
        assertEquals("xml",
                TaintTraceQueryService.extractClassTokenFromTitle("xml.select:L74.SQL_INJECTION"));
    }

    @Test
    void fallbackRejectsEvidenceFromOtherClass() {
        // 00008167 场景：fingerprint 未匹配，方法名 doGet 在 Benchmark 项目里数百个类共有，
        // 候选证据全部来自别的类（BenchmarkTest01067）→ 宁缺毋滥，报证据缺失而不是展示别人的 100%
        FindingEvidenceRepository evidenceRepository = mock(FindingEvidenceRepository.class);
        ProjectFindingRepository findingRepository = mock(ProjectFindingRepository.class);
        TaintTraceQueryService service = new TaintTraceQueryService(
                evidenceRepository, findingRepository, new ObjectMapper());

        ProjectFinding finding = platformFinding(55L, "fp-8167", "BenchmarkTest00021.doGet.注入漏洞");
        when(findingRepository.findByVulnNo("AVUL-SAST-00008167")).thenReturn(Optional.of(finding));
        when(evidenceRepository.findFirstByProjectIdAndFindingFingerprintOrderByIdDesc(55L, "fp-8167"))
                .thenReturn(Optional.<FindingEvidence>empty());
        FindingEvidence wrongClass = evidence(54214L,
                "{\"finding\":{\"title\":\"BenchmarkTest01067.doPost.COMMAND_INJECTION\"}}");
        when(evidenceRepository.findTop20ByProjectIdAndEvidenceJsonContainingOrderByIdDesc(55L, "doGet"))
                .thenReturn(Collections.singletonList(wrongClass));

        Map<String, Object> detail = service.detailByVulnNo("AVUL-SAST-00008167");

        assertTrue(detail.containsKey("evidenceMissing"));
        assertNull(detail.get("proofStatus"));
        assertNull(detail.get("matchNote"));
        assertEquals("BenchmarkTest00021.doGet.注入漏洞", detail.get("title"));
    }

    @Test
    void fallbackPrefersSameClassCandidate() {
        // 同类候选存在时正常命中：即使别的类的证据更新（id 更大排在前面），也必须选同类那条
        FindingEvidenceRepository evidenceRepository = mock(FindingEvidenceRepository.class);
        ProjectFindingRepository findingRepository = mock(ProjectFindingRepository.class);
        TaintTraceQueryService service = new TaintTraceQueryService(
                evidenceRepository, findingRepository, new ObjectMapper());

        ProjectFinding finding = platformFinding(55L, "fp-8167", "BenchmarkTest00021.doGet.注入漏洞");
        when(findingRepository.findByVulnNo("AVUL-SAST-00008167")).thenReturn(Optional.of(finding));
        when(evidenceRepository.findFirstByProjectIdAndFindingFingerprintOrderByIdDesc(55L, "fp-8167"))
                .thenReturn(Optional.<FindingEvidence>empty());
        FindingEvidence otherClass = evidence(54300L,
                "{\"finding\":{\"title\":\"BenchmarkTest01067.doGet.注入漏洞\"}}");
        FindingEvidence sameClass = evidence(54200L,
                "{\"finding\":{\"title\":\"BenchmarkTest00021.doGet.注入漏洞\"}}");
        when(evidenceRepository.findTop20ByProjectIdAndEvidenceJsonContainingOrderByIdDesc(55L, "doGet"))
                .thenReturn(Arrays.asList(otherClass, sameClass));

        Map<String, Object> detail = service.detailByVulnNo("AVUL-SAST-00008167");

        assertEquals(54200L, detail.get("evidenceId"));
        assertEquals("fingerprint 未匹配，按方法名 doGet 回退命中证据", detail.get("matchNote"));
    }

    private static ProjectFinding platformFinding(Long projectId, String fingerprint, String title) {
        Project project = mock(Project.class);
        when(project.getId()).thenReturn(projectId);
        ProjectFinding finding = mock(ProjectFinding.class);
        when(finding.getVulnNo()).thenReturn("AVUL-SAST-00008167");
        when(finding.getProject()).thenReturn(project);
        when(finding.getFingerprint()).thenReturn(fingerprint);
        when(finding.getTitle()).thenReturn(title);
        return finding;
    }

    private static FindingEvidence evidence(Long id, String evidenceJson) {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(id);
        evidence.setVulnNo("VN-20260905-" + id);
        evidence.setEvidenceJson(evidenceJson);
        return evidence;
    }
}
