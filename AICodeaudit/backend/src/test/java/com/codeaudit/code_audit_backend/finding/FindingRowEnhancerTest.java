package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService.TaintPathStats;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 台账轻量行增强（结果体验重做）：代表快照行取最新任务、chainCount 数全部快照行、
 * 路径统计与输入源标记取不到留 null、负责人用户名批量解析；查询次数固定，不随行数增长（无 N+1）。
 */
@ExtendWith(MockitoExtension.class)
class FindingRowEnhancerTest {

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private UserRepository userRepository;

    private FindingRowEnhancer enhancer;

    @BeforeEach
    void setUp() {
        enhancer = new FindingRowEnhancer(vulnerabilityRepository, vulnerabilityService, userRepository);
    }

    @Test
    void representativeIsTheRowOfTheLatestTask_lowestIdWithinThatTask() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(1L, 11L, "SQL_INJECTION", "CANDIDATE", true, 0.45, "unchanged", 300L),
                row(1L, 12L, "SQL_INJECTION", "PROVEN", true, 0.92, "added", 500L),
                // 同一任务两条：取 id 最小的一条做代表（与发现列表按 finding 折叠的约定一致）
                row(1L, 10L, "SQL_INJECTION", "SANITIZED", false, 0.30, "unchanged", 500L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(Collections.singletonList(1L));

        FindingSnapshotFacts factsOfOne = facts.get(1L);
        assertEquals(Long.valueOf(10L), factsOfOne.getSnapshotId());
        assertEquals("SANITIZED", factsOfOne.getEngineVerdict());
        assertEquals(Boolean.FALSE, factsOfOne.getHit());
        assertEquals(Double.valueOf(0.30), factsOfOne.getConfidenceScore());
        assertEquals("unchanged", factsOfOne.getDiffStatus());
        assertEquals(Integer.valueOf(3), factsOfOne.getChainCount());
        assertFalse(factsOfOne.isRequiresLlmScreening());
    }

    @Test
    void patrolRowsWithoutATaskRankAfterEveryTaskRow() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(2L, 21L, "IDOR", null, null, null, "added", null),
                row(2L, 22L, "IDOR", "CANDIDATE", true, 0.4, "unchanged", 77L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        FindingSnapshotFacts factsOfOne = enhancer.snapshotFacts(Collections.singletonList(2L)).get(2L);

        assertEquals(Long.valueOf(22L), factsOfOne.getSnapshotId(), "有任务的行先于无任务的巡检行");
        assertEquals("CANDIDATE", factsOfOne.getEngineVerdict());
    }

    @Test
    void anyChainRowRequiringLlmScreeningFlagsTheFinding() {
        // 与发现看板同口径：SAST 来源（存量行来源为空）的控制范式行命中；巡检来源的同类行与污点型不命中
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(Arrays.asList(
                row(3L, 31L, "IDOR", "CANDIDATE", null, null, null, 77L),
                row(4L, 41L, "IDOR", "CANDIDATE", null, null, null, 77L),
                row(5L, 51L, "SQL_INJECTION", "PROVEN", true, 0.9, null, 77L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any())).thenReturn(Arrays.asList(
                new Object[]{3L, "IDOR — 越权访问漏洞", null},
                new Object[]{4L, "IDOR", "LLM"},
                new Object[]{5L, "SQL_INJECTION", "SAST"}));

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(Arrays.asList(3L, 4L, 5L));

        assertTrue(facts.get(3L).isRequiresLlmScreening());
        assertFalse(facts.get(4L).isRequiresLlmScreening());
        assertFalse(facts.get(5L).isRequiresLlmScreening());
    }

    @Test
    void findingsWithoutSnapshotRowsStayNullInsteadOfInventingDefaults() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(9L);
        row.setStatus("fixed_candidate");

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getSnapshotId());
        assertNull(row.getChainCount(), "没有快照行时不数成 0：前端据此隐藏路径数");
        assertNull(row.getEngineVerdict());
        assertNull(row.getVulnType());
        assertNull(row.getPathTotal());
        assertNull(row.getInputSourceMark());
        assertEquals(Boolean.FALSE, row.getRequiresLlmScreening());
        // 没有代表行就不去解析路径统计
        verify(vulnerabilityService, times(0)).resolveTaintPathStats(any());
        verify(userRepository, times(0)).findAllById(any());
    }

    @Test
    void enrichUsesAConstantNumberOfQueriesRegardlessOfRowCount() {
        List<Object[]> ledgerRows = new ArrayList<Object[]>();
        List<ProjectFindingDTO> rows = new ArrayList<ProjectFindingDTO>();
        for (long id = 1; id <= 120; id++) {
            ledgerRows.add(row(id, 1000 + id, "SQL_INJECTION", "PROVEN", true, 0.9, "added", 500L));
            ProjectFindingDTO dto = new ProjectFindingDTO();
            dto.setId(id);
            dto.setAssigneeUserId(id % 2 == 0 ? 77L : null);
            rows.add(dto);
        }
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any())).thenReturn(ledgerRows);
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        Map<Long, TaintPathStats> stats = new HashMap<Long, TaintPathStats>();
        stats.put(1003L, new TaintPathStats(5, 3, 3, "WEB"));
        when(vulnerabilityService.resolveTaintPathStats(any())).thenReturn(stats);
        User alice = new User();
        alice.setId(77L);
        alice.setUsername("alice");
        when(userRepository.findAllById(anyCollection())).thenReturn(Collections.singletonList(alice));

        enhancer.enrich(rows);

        // 120 行：快照行投影 1 次、甄别投影 1 次、路径统计 1 次、用户名 1 次——与行数无关
        verify(vulnerabilityRepository, times(1)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(1)).findScreeningRowsByFindingIds(any());
        verify(vulnerabilityService, times(1)).resolveTaintPathStats(any());
        verify(userRepository, times(1)).findAllById(anyCollection());

        ProjectFindingDTO third = rows.get(2);
        assertEquals(Long.valueOf(1003L), third.getSnapshotId());
        assertEquals("SQL_INJECTION", third.getVulnType());
        assertEquals("PROVEN", third.getEngineVerdict());
        assertEquals(Double.valueOf(0.9), third.getConfidenceScore());
        assertEquals("added", third.getDiffStatus());
        assertEquals(Integer.valueOf(1), third.getChainCount());
        assertEquals(Integer.valueOf(5), third.getPathTotal());
        assertEquals(Integer.valueOf(3), third.getPathCompleted());
        assertEquals("WEB", third.getInputSourceMark());
        assertNull(third.getAssigneeName(), "没有负责人就没有用户名");
        // 没有证据的行：路径统计与输入源标记保持 null（不伪造 UNKNOWN 或单路径）
        ProjectFindingDTO fourth = rows.get(3);
        assertNull(fourth.getPathTotal());
        assertNull(fourth.getInputSourceMark());
        assertEquals("alice", fourth.getAssigneeName());
        assertEquals(Long.valueOf(1004L), fourth.getSnapshotId());
    }

    @Test
    void largeIdSetsAreQueriedInChunks() {
        List<Long> ids = new ArrayList<Long>();
        for (long id = 1; id <= 1201; id++) {
            ids.add(id);
        }
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());

        Map<Long, FindingSnapshotFacts> facts = enhancer.snapshotFacts(ids);

        assertEquals(1201, facts.size());
        verify(vulnerabilityRepository, times(3)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(3)).findScreeningRowsByFindingIds(any());
    }

    @Test
    void emptyPageSkipsEveryLookup() {
        enhancer.enrich(new ArrayList<ProjectFindingDTO>());
        enhancer.enrich(null);

        verify(vulnerabilityRepository, times(0)).findLedgerRowsByFindingIds(any());
        verify(vulnerabilityRepository, times(0)).findScreeningRowsByFindingIds(any());
        verify(vulnerabilityService, times(0)).resolveTaintPathStats(any());
        verify(userRepository, times(0)).findAllById(any());
    }

    @Test
    void enrichmentFailureLeavesFieldsNullInsteadOfFailingTheRequest() {
        when(vulnerabilityRepository.findLedgerRowsByFindingIds(any()))
                .thenThrow(new IllegalStateException("db down"));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(any()))
                .thenReturn(Collections.<Object[]>emptyList());
        ProjectFindingDTO row = new ProjectFindingDTO();
        row.setId(5L);

        enhancer.enrich(Collections.singletonList(row));

        assertNull(row.getSnapshotId());
        assertEquals(Boolean.FALSE, row.getRequiresLlmScreening());
    }

    private static Object[] row(Long findingId, Long id, String type, String proofStatus, Boolean hit,
                                Double confidence, String diffStatus, Long auditTaskId) {
        return new Object[]{findingId, id, type, proofStatus, hit, confidence, diffStatus, auditTaskId};
    }
}
