package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * buildAuditTargets 语义分组行为测试：16678 复现场景（同 finding 的多条链路行）
 * 折叠为组 target；kill switch 关闭 / 路径级点名审计时精确回退旧行为。
 */
@ExtendWith(MockitoExtension.class)
class HitDefectAuditOrchestratorGroupingTest {

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private VulnerabilityAuditPathService vulnerabilityAuditPathService;

    private HitDefectAuditOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        AuditTargetGrouper grouper = new AuditTargetGrouper(extractor);
        orchestrator = new HitDefectAuditOrchestrator(
                vulnerabilityService, projectConfigService, extractor,
                null, null, null, null, null, null, null, null, null, null,
                vulnerabilityAuditPathService, grouper, new PathVerdictDeriver(vulnerabilityAuditPathService),
                null, null, null, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(orchestrator, "pathGroupingEnabled", true);
        ReflectionTestUtils.setField(orchestrator, "pathGroupingMode", "class");
        ReflectionTestUtils.setField(orchestrator, "pathGroupingMaxPathsPerSession", 20);
    }

    @Test
    void sameFindingChainsCollapseIntoGroupTargetWithDerivedMembers() {
        // 3 个漏洞行（同 finding 16678），各 1 条链，root/sink 相同、中段不同
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        pathFor(invocation.getArgument(0, VulnerabilityDTO.class))));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(vuln(101L, "mid1"), vuln(102L, "a-b-c"), vuln(103L, "x-y")),
                false, null, null);

        // 3 路径 → 1 个组 target
        assertEquals(1, targets.size());
        HitDefectAuditOrchestrator.AuditTarget target = targets.get(0);
        assertNotNull(target.getGroupKey());
        assertTrue(target.hasDerivedMembers());
        assertEquals(2, target.getDerivedMembers().size());
        // 代表=最深链（102 行 5 跳）
        assertEquals(Long.valueOf(102L), target.getVulnerability().getId());
    }

    @Test
    void killSwitchOffFallsBackToPerPathTargets() {
        ReflectionTestUtils.setField(orchestrator, "pathGroupingEnabled", false);
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        pathFor(invocation.getArgument(0, VulnerabilityDTO.class))));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(vuln(101L, "mid1"), vuln(102L, "a-b-c"), vuln(103L, "x-y")),
                false, null, null);

        // 旧行为：每路径一个 target，无组
        assertEquals(3, targets.size());
        for (HitDefectAuditOrchestrator.AuditTarget target : targets) {
            assertNull(target.getGroupKey());
            assertTrue(!target.hasDerivedMembers());
        }
    }

    @Test
    void unimplementedFindingModeBehavesAsDisabled() {
        ReflectionTestUtils.setField(orchestrator, "pathGroupingMode", "finding");
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        pathFor(invocation.getArgument(0, VulnerabilityDTO.class))));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(vuln(101L, "mid1"), vuln(102L, "a-b-c")),
                false, null, null);

        assertEquals(2, targets.size());
        for (HitDefectAuditOrchestrator.AuditTarget target : targets) {
            assertNull(target.getGroupKey());
        }
    }

    @Test
    void pathScopedAuditBypassesGroupingEntirely() {
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        pathFor(invocation.getArgument(0, VulnerabilityDTO.class))));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(vuln(101L, "mid1"), vuln(102L, "a-b-c"), vuln(103L, "x-y")),
                false, null, "hash-101");

        // 路径级点名：只有命中 pathKeyHash 的单路径 target，绝不组化
        assertEquals(1, targets.size());
        HitDefectAuditOrchestrator.AuditTarget target = targets.get(0);
        assertEquals(Long.valueOf(101L), target.getVulnerability().getId());
        assertNull(target.getGroupKey());
        assertTrue(!target.hasDerivedMembers());
    }

    @Test
    void singleMemberGroupDegradesToPlainTarget() {
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(invocation -> Collections.singletonList(
                        pathFor(invocation.getArgument(0, VulnerabilityDTO.class))));

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Collections.singletonList(vuln(101L, "mid1")),
                false, null, null);

        assertEquals(1, targets.size());
        assertNull(targets.get(0).getGroupKey());
        assertTrue(!targets.get(0).hasDerivedMembers());
    }

    // ---- fixtures：101=3跳、102=5跳、103=4跳，root/sink 相同 ----

    private static VulnerabilityDTO vuln(Long id, String middle) {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(id);
        vuln.setProjectId(72L);
        vuln.setFindingId(16678L);
        vuln.setProofStatus("CANDIDATE");
        vuln.setType("TEMPLATE_INJECTION");
        vuln.setFile("FreeMarkerUtils.java");
        vuln.setMethodName("a");
        return vuln;
    }

    private static VulnerabilityAuditPath pathFor(VulnerabilityDTO vuln) {
        long id = vuln.getId();
        int hops;
        String[] mids;
        if (id == 101L) {
            hops = 3;
            mids = new String[]{"mid1()V"};
        } else if (id == 102L) {
            hops = 5;
            mids = new String[]{"a()V", "b()V", "c()V"};
        } else {
            hops = 4;
            mids = new String[]{"x()V", "y()V"};
        }
        String[] ids = new String[mids.length + 2];
        ids[0] = "entry.run()V";
        System.arraycopy(mids, 0, ids, 1, mids.length);
        ids[ids.length - 1] = "sink.exec()V";

        StringBuilder json = new StringBuilder("{");
        StringBuilder rel = new StringBuilder();
        for (int i = 0; i < ids.length; i++) {
            String var = "n" + i;
            if (i > 0) {
                rel.append("->");
            }
            rel.append(var);
            json.append("\"").append(var).append("\":{\"properties\":{\"logicalId\":\"")
                    .append(ids[i]).append("\"}},");
        }
        json.append("\"relationship\":\"").append(rel).append("\"}");

        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(id);
        path.setVulnerabilityId(id);
        path.setPathIndex(1);
        path.setPathKeyHash("hash-" + id);
        path.setRelationship(rel.toString());
        path.setCallGraphJson(json.toString());
        return path;
    }
}
