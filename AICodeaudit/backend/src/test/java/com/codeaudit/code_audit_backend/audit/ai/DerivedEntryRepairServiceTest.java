package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 派生链路入口一致性存量修复单测（AVUL-SAST-00022004 复发形态整改 W3）：
 * 孤儿代表/入口锚不一致的派生行重置；克隆聚合（跨行嵌入 pathResults）清空；
 * 入口事实不可得与锚不可解析不裁决（诚实面）；缺省 dryRun 只出清单。
 */
@ExtendWith(MockitoExtension.class)
class DerivedEntryRepairServiceTest {

    @Mock
    private VulnerabilityAuditPathRepository pathRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private VulnerabilityAuditPathService pathService;
    @Mock
    private VulnerabilityService vulnerabilityService;

    @Test
    void dryRun只出清单不写库() {
        DerivedEntryRepairService service = service(controllerHeadResolver(true));
        // 成员 201（avatar 链）派生自代表 900（upload 链）→ 入口不一致候选
        VulnerabilityAuditPath member = derivedRow(201L, 100L, 900L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        when(pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(7L))
                .thenReturn(Collections.singletonList(member));
        when(pathService.findPath(900L)).thenReturn(repRow(900L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V")));
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.<Vulnerability>emptyList());

        DerivedEntryRepairService.RepairReport report = service.repair(7L, true);

        assertEquals(1, report.getScannedDerivedPaths());
        assertEquals(1, report.getEntryMismatchPaths().size());
        assertEquals(900L, report.getEntryMismatchPaths().get(0).getRepresentativePathId().longValue());
        assertEquals("ENTRY_MISMATCH", report.getEntryMismatchPaths().get(0).getReason());
        assertTrue(report.getCloneAggregates().isEmpty());
        verify(pathService, never()).resetPathForReaudit(anyLong());
        verify(vulnerabilityService, never()).saveVulnerabilityAiAuditResult(
                anyLong(), any(), any(), any());
    }

    @Test
    void 执行时重置入口不一致派生行() {
        DerivedEntryRepairService service = service(controllerHeadResolver(true));
        VulnerabilityAuditPath member = derivedRow(201L, 100L, 900L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        when(pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(7L))
                .thenReturn(Collections.singletonList(member));
        when(pathService.findPath(900L)).thenReturn(repRow(900L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V")));
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.<Vulnerability>emptyList());

        DerivedEntryRepairService.RepairReport report = service.repair(7L, false);

        assertEquals(1, report.getResetPaths());
        verify(pathService).resetPathForReaudit(201L);
    }

    @Test
    void 孤儿代表行被清点并在执行时重置() {
        DerivedEntryRepairService service = service(controllerHeadResolver(true));
        VulnerabilityAuditPath member = derivedRow(201L, 100L, 99999L,
                chain("com.acme.mall.resource.FileController.avatar(...)V", "save(...)V"));
        when(pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(7L))
                .thenReturn(Collections.singletonList(member));
        // 代表行已不存在（如 00022004 旧行 159948/159949 删除后遗留的孤儿派生行）
        when(pathService.findPath(99999L)).thenReturn(null);
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.<Vulnerability>emptyList());

        DerivedEntryRepairService.RepairReport report = service.repair(7L, false);

        assertEquals(1, report.getOrphanDerivedPaths().size());
        assertEquals("ORPHAN_REPRESENTATIVE", report.getOrphanDerivedPaths().get(0).getReason());
        verify(pathService).resetPathForReaudit(201L);
    }

    @Test
    void 锚不可解析或事实不可得不裁决() {
        // 截断链（无 Controller 节点 → 锚 null）与事实不可得（available=false）都不进候选
        DerivedEntryRepairService service = service(controllerHeadResolver(true));
        VulnerabilityAuditPath truncatedMember = derivedRow(210L, 100L, 900L,
                chain("com.acme.mall.resource.FileStorageService.save(...)V", "write(...)V"));
        when(pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(7L))
                .thenReturn(Collections.singletonList(truncatedMember));
        when(pathService.findPath(900L)).thenReturn(repRow(900L,
                chain("com.acme.mall.resource.FileController.upload(...)V", "save(...)V")));
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.<Vulnerability>emptyList());

        DerivedEntryRepairService.RepairReport report = service.repair(7L, true);

        assertTrue(report.getEntryMismatchPaths().isEmpty());
        assertTrue(report.getOrphanDerivedPaths().isEmpty());
        verify(pathService, never()).resetPathForReaudit(anyLong());
    }

    @Test
    void 克隆聚合漏洞行被清点并在执行时清空() {
        DerivedEntryRepairService service = service(controllerHeadResolver(false));
        // 聚合 pathResults 内嵌他行 vulnerabilityId（增量克隆产物，00022004 形态）
        Vulnerability cloneRow = vulnRow(160252L, "{\"pathCount\":1,\"pathResults\":["
                + "{\"pathId\":14520,\"vulnerabilityId\":159949,\"aiAuditResult\":\"POC\"}]}");
        Vulnerability ownRow = vulnRow(160250L, "{\"pathCount\":1,\"pathResults\":["
                + "{\"pathId\":14530,\"vulnerabilityId\":160250,\"aiAuditResult\":\"POC\"}]}");
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Arrays.asList(cloneRow, ownRow));
        when(pathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull(7L))
                .thenReturn(Collections.<VulnerabilityAuditPath>emptyList());

        DerivedEntryRepairService.RepairReport report = service.repair(7L, false);

        assertEquals(2, report.getScannedVulnRows());
        assertEquals(1, report.getCloneAggregates().size());
        assertEquals(Long.valueOf(160252L), report.getCloneAggregates().get(0).getVulnerabilityId());
        assertEquals(1, report.getClearedAggregates());
        // 自嵌聚合（vulnerabilityId=本行 id）不动
        verify(vulnerabilityService).saveVulnerabilityAiAuditResult(
                eq(160252L), isNull(), isNull(), isNull());
        verify(vulnerabilityService, never()).saveVulnerabilityAiAuditResult(
                eq(160250L), any(), any(), any());
    }

    @Test
    void 聚合JSON解析失败或非聚合形态不裁决() {
        // 无 pathResults 键 / 解析失败 → 空集合（不裁决）
        assertTrue(DerivedEntryRepairService.foreignEmbeddedVulnIds(
                1L, "{\"pathCount\":0}").isEmpty());
        assertTrue(DerivedEntryRepairService.foreignEmbeddedVulnIds(1L, "not-json{").isEmpty());
        assertTrue(DerivedEntryRepairService.foreignEmbeddedVulnIds(1L, null).isEmpty());
        // 数字形态（fastjson 解析为 Integer/Long）与字符串形态都识别（两个跨行嵌入都算）
        assertEquals(2, DerivedEntryRepairService.foreignEmbeddedVulnIds(1L,
                "{\"pathResults\":[{\"vulnerabilityId\":2},{\"vulnerabilityId\":\"3\"}]}").size());
        // 自嵌（vulnerabilityId=本行 id）不算跨行
        assertTrue(DerivedEntryRepairService.foreignEmbeddedVulnIds(2L,
                "{\"pathResults\":[{\"vulnerabilityId\":2}]}").isEmpty());
    }

    // ---- fixtures ----

    private DerivedEntryRepairService service(ChainEntryAnchorResolver resolver) {
        return new DerivedEntryRepairService(pathRepository, vulnerabilityRepository,
                pathService, vulnerabilityService, resolver, new CallChainCodeExtractor());
    }

    /** 入口清单语义 stub（与 PathVerdictDeriverTest 同构）：Controller 链首 → 锚=链首签名。 */
    private static ChainEntryAnchorResolver controllerHeadResolver(final boolean available) {
        return new ChainEntryAnchorResolver() {
            @Override
            public boolean entryFactsAvailable(Long projectId) {
                return available;
            }

            @Override
            public String entryAnchorOf(Long projectId, java.util.List<CallChainNode> nodes) {
                if (!available || nodes == null || nodes.isEmpty()) {
                    return null;
                }
                String head = nodes.get(0).getLogicalSignature();
                return head != null && head.contains("FileController") ? head : null;
            }
        };
    }

    private static VulnerabilityAuditPath derivedRow(Long id, Long vulnId, Long derivedFrom,
                                                     String callGraphJson) {
        VulnerabilityAuditPath row = new VulnerabilityAuditPath();
        row.setId(id);
        row.setVulnerabilityId(vulnId);
        row.setProjectId(7L);
        row.setDerivedFrom(derivedFrom);
        row.setCallGraphJson(callGraphJson);
        row.setActive(true);
        return row;
    }

    private static VulnerabilityAuditPath repRow(Long id, String callGraphJson) {
        VulnerabilityAuditPath row = new VulnerabilityAuditPath();
        row.setId(id);
        row.setVulnerabilityId(100L);
        row.setProjectId(7L);
        row.setCallGraphJson(callGraphJson);
        row.setActive(true);
        return row;
    }

    private static Vulnerability vulnRow(Long id, String aggregateJson) {
        Vulnerability vuln = new Vulnerability();
        vuln.setId(id);
        com.codeaudit.code_audit_backend.model.Project project = new com.codeaudit.code_audit_backend.model.Project();
        project.setId(7L);
        vuln.setProject(project);
        vuln.setAiAuditResult(aggregateJson);
        return vuln;
    }

    private static String chain(String... logicalIds) {
        StringBuilder json = new StringBuilder("{");
        StringBuilder rel = new StringBuilder();
        for (int i = 0; i < logicalIds.length; i++) {
            String var = "n" + i;
            if (i > 0) {
                rel.append("->");
            }
            rel.append(var);
            json.append("\"").append(var).append("\":{\"properties\":{\"logicalId\":\"")
                    .append(logicalIds[i])
                    .append("\",\"name\":\"m").append(i).append("\"}},");
        }
        json.append("\"relationship\":\"").append(rel).append("\"}");
        return json.toString();
    }
}
