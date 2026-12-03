package com.codeaudit.code_audit_backend.service.governance;

import com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO;
import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.GovernanceQueryRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 管理视角聚合：口径逐项（未关闭、高危、逾期、7 日内到期、不完整扫描、较上次新增）、
 * 按业务线 / 系统过滤、合计与业务线归并、空数据不报错。状态与日期的判定条件在仓储的聚合查询里，
 * 由 {@link GovernanceQueryRepositoryTest} 对着真实数据源逐条锁定；这里验证汇总与编排。
 */
@ExtendWith(MockitoExtension.class)
class GovernanceDashboardServiceTest {

    private static final long ERP = 1L;
    private static final long CRM = 2L;
    private static final long PORTAL = 3L;
    private static final long TRADE_LINE = 3L;
    private static final long OUTER_LINE = 5L;

    @Mock
    private GovernanceQueryRepository repository;
    @Mock
    private BusinessLineRepository businessLineRepository;
    @Mock
    private FindingDiffService findingDiffService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts;
    @Mock
    private com.codeaudit.code_audit_backend.finding.AiCalibrationService aiCalibrationService;
    @Mock
    private com.codeaudit.code_audit_backend.repository.ProjectFindingRepository projectFindingRepository;

    private GovernanceDashboardService service;

    @BeforeEach
    void setUp() {
        service = new GovernanceDashboardService(repository, businessLineRepository, findingDiffService,
                followUpFacts, aiCalibrationService, projectFindingRepository);
    }

    @Test
    void get_aggregatesTheLedgerViewPerSystemAndInTotals() {
        stubEstate();
        stubDiff(11L, 991L, diff(10, 5, 1), true);
        stubDiff(12L, 992L, diff(0, 0, 0), false);
        when(findingDiffService.diffFromPrevious(31L, 993L))
                .thenThrow(new FindingDiffService.FindingDiffException(400, "仅支持比较同一分析引擎的扫描任务"));

        GovernanceDashboardDTO dto = service.get(null, null);

        // 合计：口径逐项
        GovernanceDashboardDTO.Totals totals = dto.getTotals();
        assertEquals(3, totals.getSystems());
        assertEquals(4, totals.getProjects());
        assertEquals(120, totals.getOpen(), "未关闭 = 待处理 + 已确认 + 疑似已修复");
        assertEquals(1, totals.getCriticalOpen());
        assertEquals(100, totals.getHighOpen(), "高危未关闭不含已修复 / 误报等已关闭的行");
        assertEquals(2, totals.getOverdue());
        assertEquals(3, totals.getDueWithin7Days());
        assertEquals(10, totals.getNewSincePrevious(), "各项目较上次新增之和；取不到的项目按 0");
        assertFalse(totals.isDiffAvailable(), "门户的版本对比取不到：标明 newSincePrevious 偏小");
        assertEquals(2, totals.getIncompleteScans(),
                "ERP（调用链截断）+ 门户（COMPLETE 但查询超时）；CRM 从未扫描不计入");
        assertEquals(14, totals.getPendingReverify());
        assertEquals(8, totals.getRiskAccepted());

        // 系统：按风险排序（严重未关闭 → 高危未关闭 → …）
        assertEquals(Arrays.asList(ERP, CRM, PORTAL), ids(dto.getSystems()));

        GovernanceDashboardDTO.SystemRow erp = system(dto, ERP);
        assertEquals("ERP", erp.getSystemName());
        assertEquals(Long.valueOf(TRADE_LINE), erp.getBusinessLineId());
        assertEquals("核心交易", erp.getBusinessLineName());
        assertEquals(2, erp.getProjectCount());
        assertEquals(15, erp.getOpen());
        assertEquals(5, erp.getConfirmed());
        assertEquals(1, erp.getCriticalOpen());
        assertEquals(9, erp.getHighOpen());
        assertEquals(2, erp.getOverdue());
        assertEquals(3, erp.getDueWithin7Days());
        assertEquals(3, erp.getPendingReverify());
        assertEquals(1, erp.getRiskAccepted());
        assertFalse(erp.isLastScanComplete(), "系统内任一项目的最近扫描不完整即不完整");
        assertEquals(Collections.singletonList("调用链查询被截断"), erp.getIncompleteReasons());
        // 最近扫描 = 系统内各项目最近扫描里最晚的一次
        assertEquals("2026-11-12T10:00:00", erp.getLastScanAt());
        assertEquals(Long.valueOf(992L), erp.getLastScanTaskId());
        assertEquals(10, erp.getDiffFromPrevious().getAdded());
        assertEquals(5, erp.getDiffFromPrevious().getFixed());
        assertEquals(1, erp.getDiffFromPrevious().getRegressed());
        assertTrue(erp.getDiffFromPrevious().isDiffAvailable());
        assertTrue(erp.getDiffFromPrevious().isBaselineAvailable());

        GovernanceDashboardDTO.SystemRow crm = system(dto, CRM);
        assertEquals(105, crm.getOpen());
        assertEquals(91, crm.getHighOpen());
        assertNull(crm.getLastScanAt(), "从未扫描");
        assertNull(crm.getLastScanTaskId());
        assertFalse(crm.isLastScanComplete());
        assertTrue(crm.getIncompleteReasons().isEmpty(), "没有扫描就谈不上「未完成的类别」");
        assertEquals(0, crm.getDiffFromPrevious().getAdded());
        assertTrue(crm.getDiffFromPrevious().isDiffAvailable(), "没有扫描不算取不到");
        assertFalse(crm.getDiffFromPrevious().isBaselineAvailable());

        GovernanceDashboardDTO.SystemRow portal = system(dto, PORTAL);
        assertEquals(0, portal.getOpen(), "没有台账行就是 0，不报错");
        assertEquals(1, portal.getProjectCount());
        assertFalse(portal.isLastScanComplete());
        assertEquals(Collections.singletonList("调用链查询超时"), portal.getIncompleteReasons(),
                "completeness 写着 COMPLETE 但带超时告警：仍按不完整");
        assertFalse(portal.getDiffFromPrevious().isDiffAvailable());
        assertEquals(0, portal.getDiffFromPrevious().getAdded(), "取不到按 0");

        // 业务线归并
        assertEquals(2, dto.getBusinessLines().size());
        GovernanceDashboardDTO.BusinessLineRow trade = dto.getBusinessLines().get(0);
        assertEquals(Long.valueOf(TRADE_LINE), trade.getBusinessLineId());
        assertEquals("核心交易", trade.getBusinessLineName());
        assertEquals(2, trade.getSystemCount());
        assertEquals(1, trade.getCriticalOpen());
        assertEquals(100, trade.getHighOpen());
        assertEquals(2, trade.getOverdue());
        assertEquals(3, trade.getDueWithin7Days());
        GovernanceDashboardDTO.BusinessLineRow outer = dto.getBusinessLines().get(1);
        assertEquals(Long.valueOf(OUTER_LINE), outer.getBusinessLineId());
        assertEquals(1, outer.getSystemCount());
        assertEquals(0, outer.getHighOpen());

        // 日期口径交给查询：逾期 < 今天，7 日内到期 = 今天 .. 今天 + 7（闭区间）
        LocalDate today = LocalDate.now();
        verify(repository).countLedgerByProject(eq(Arrays.asList(11L, 12L, 21L, 31L)), eq(today), eq(today.plusDays(7)));
        verify(repository).findLatestSuccessfulScans(anyCollection(), eq(AuditTask.TaskStatus.success),
                eq(AuditTask.TaskKind.SCAN));
        verify(repository, never()).findResultSummaries(anyCollection());
    }

    @Test
    void get_filtersByBusinessLine() {
        stubEstate();
        stubDiff(31L, 993L, diff(0, 0, 0), false);

        GovernanceDashboardDTO dto = service.get(OUTER_LINE, null);

        assertEquals(Collections.singletonList(PORTAL), ids(dto.getSystems()));
        assertEquals(1, dto.getTotals().getSystems());
        assertEquals(1, dto.getTotals().getProjects());
        verify(repository).findProjectsInSystems(Collections.singleton(PORTAL));
        verify(findingDiffService, never()).diffFromPrevious(eq(11L), any());
        assertEquals(1, dto.getBusinessLines().size());
        assertEquals(Long.valueOf(OUTER_LINE), dto.getBusinessLines().get(0).getBusinessLineId());
        assertEquals("对外", dto.getBusinessLines().get(0).getBusinessLineName());
    }

    @Test
    void get_filtersBySystemAndRejectsAnUnknownSystem() {
        stubEstate();

        GovernanceDashboardDTO dto = service.get(null, CRM);

        assertEquals(Collections.singletonList(CRM), ids(dto.getSystems()));
        assertEquals(1, dto.getTotals().getProjects());
        assertEquals(105, dto.getTotals().getOpen());
        verify(findingDiffService, never()).diffFromPrevious(any(), any());

        // 不存在的系统 / 不在该业务线下的系统：404（IllegalArgumentException），且不去查台账
        Mockito.clearInvocations(repository);
        IllegalArgumentException missing = assertThrows(IllegalArgumentException.class, () -> service.get(null, 404L));
        assertTrue(missing.getMessage().contains("404"), missing.getMessage());
        IllegalArgumentException wrongLine = assertThrows(IllegalArgumentException.class,
                () -> service.get(TRADE_LINE, PORTAL));
        assertTrue(wrongLine.getMessage().contains("不在业务线"), wrongLine.getMessage());
        verify(repository, never()).findProjectsInSystems(anyCollection());
        verify(repository, never()).countLedgerByProject(anyCollection(), any(), any());
    }

    @Test
    void get_returnsZerosWhenThereIsNoDataAtAll() {
        when(repository.findSystemsInScope(any(), any()))
                .thenReturn(Collections.<GovernanceQueryRepository.SystemRow>emptyList());

        GovernanceDashboardDTO dto = service.get(null, null);

        assertEquals(0, dto.getTotals().getSystems());
        assertEquals(0, dto.getTotals().getProjects());
        assertEquals(0, dto.getTotals().getOpen());
        assertEquals(0, dto.getTotals().getCriticalOpen());
        assertEquals(0, dto.getTotals().getHighOpen());
        assertEquals(0, dto.getTotals().getOverdue());
        assertEquals(0, dto.getTotals().getDueWithin7Days());
        assertEquals(0, dto.getTotals().getNewSincePrevious());
        assertEquals(0, dto.getTotals().getIncompleteScans());
        assertTrue(dto.getTotals().isDiffAvailable());
        assertTrue(dto.getSystems().isEmpty());
        assertTrue(dto.getBusinessLines().isEmpty());
        // 没有系统就没有项目：不带空 IN 列表去查库，也不做版本对比
        verify(repository, never()).findProjectsInSystems(anyCollection());
        verify(repository, never()).countLedgerByProject(anyCollection(), any(), any());
        verify(repository, never()).findLatestSuccessfulScans(anyCollection(), any(), any());
        verify(findingDiffService, never()).diffFromPrevious(any(), any());
    }

    @Test
    void get_keepsAnEmptyBusinessLineListedAndRejectsAnUnknownBusinessLine() {
        when(repository.findSystemsInScope(any(), any()))
                .thenReturn(Collections.<GovernanceQueryRepository.SystemRow>emptyList());
        BusinessLine outer = new BusinessLine();
        outer.setId(OUTER_LINE);
        outer.setName("对外");
        when(businessLineRepository.findById(OUTER_LINE)).thenReturn(Optional.of(outer));
        when(businessLineRepository.findById(77L)).thenReturn(Optional.<BusinessLine>empty());

        GovernanceDashboardDTO dto = service.get(OUTER_LINE, null);

        assertEquals(0, dto.getTotals().getSystems());
        assertEquals(1, dto.getBusinessLines().size(), "业务线存在但没有系统：仍列出该业务线，各项为 0");
        assertEquals("对外", dto.getBusinessLines().get(0).getBusinessLineName());
        assertEquals(0, dto.getBusinessLines().get(0).getSystemCount());

        IllegalArgumentException missing = assertThrows(IllegalArgumentException.class, () -> service.get(77L, null));
        assertTrue(missing.getMessage().contains("77"), missing.getMessage());
    }

    @Test
    void get_readsCompletenessFromTheFullSummaryWhenTheCardIsMissing() {
        when(repository.findSystemsInScope(null, ERP)).thenReturn(
                Collections.singletonList(system(ERP, "ERP", TRADE_LINE, "核心交易")));
        when(repository.findProjectsInSystems(anyCollection())).thenReturn(
                Collections.singletonList(project(11L, ERP)));
        when(repository.findLatestSuccessfulScans(anyCollection(), any(), any())).thenReturn(
                Collections.singletonList(scan(991L, 11L, LocalDateTime.of(2026, 11, 11, 0, 36), null)));
        when(repository.findResultSummaries(anyCollection())).thenReturn(Collections.singletonList(
                summary(991L, "{\"completeness\":\"PARTIAL\",\"warnings\":[{\"code\":\"PHP_PARSE_ERRORS\",\"count\":4}]}")));
        stubDiff(11L, 991L, diff(0, 0, 0), false);

        GovernanceDashboardDTO dto = service.get(null, ERP);

        assertEquals(1, dto.getTotals().getIncompleteScans());
        assertEquals(Collections.singletonList("部分文件解析失败"), dto.getSystems().get(0).getIncompleteReasons());
        assertEquals("2026-11-11T00:36:00", dto.getSystems().get(0).getLastScanAt());
        assertEquals(Long.valueOf(991L), dto.getSystems().get(0).getLastScanTaskId());
    }

    @Test
    void get_treatsADiffThatReturnsGarbageAsUnavailableInsteadOfFailing() {
        when(repository.findSystemsInScope(any(), any())).thenReturn(
                Collections.singletonList(system(ERP, "ERP", TRADE_LINE, "核心交易")));
        when(repository.findProjectsInSystems(anyCollection())).thenReturn(
                Collections.singletonList(project(11L, ERP)));
        when(repository.findLatestSuccessfulScans(anyCollection(), any(), any())).thenReturn(
                Collections.singletonList(scan(991L, 11L, LocalDateTime.of(2026, 11, 11, 0, 36),
                        "{\"completeness\":\"COMPLETE\"}")));
        Map<String, Object> stringly = new HashMap<String, Object>();
        stringly.put("added", "7");
        stringly.put("fixed", null);
        stringly.put("regressed", 2L);
        when(findingDiffService.diffFromPrevious(11L, 991L))
                .thenReturn(null)
                .thenReturn(Collections.<String, Object>singletonMap("summary", "not-a-map"))
                .thenReturn(Collections.singletonMap("summary", stringly));

        assertFalse(service.get(null, null).getTotals().isDiffAvailable(), "返回 null：取不到");
        assertFalse(service.get(null, null).getTotals().isDiffAvailable(), "summary 不是对象：取不到");
        GovernanceDashboardDTO third = service.get(null, null);
        assertTrue(third.getTotals().isDiffAvailable());
        assertEquals(7, third.getTotals().getNewSincePrevious(), "数值以字符串给出也认");
        assertEquals(2, third.getSystems().get(0).getDiffFromPrevious().getRegressed());
        assertEquals(0, third.getSystems().get(0).getDiffFromPrevious().getFixed(), "缺项按 0");
    }

    // ------------------------------------------------------------------
    // 构造辅助
    // ------------------------------------------------------------------

    /**
     * 三个系统、四个项目：
     * ERP（核心交易）= 项目 11、12；CRM（核心交易）= 项目 21；门户（对外）= 项目 31（没有台账行）。
     * 系统查询按传入的业务线 / 系统过滤，和真实查询的行为一致。
     */
    private void stubEstate() {
        List<GovernanceQueryRepository.SystemRow> estate = Arrays.asList(
                system(ERP, "ERP", TRADE_LINE, "核心交易"),
                system(CRM, "CRM", TRADE_LINE, "核心交易"),
                system(PORTAL, "门户", OUTER_LINE, "对外"));
        when(repository.findSystemsInScope(any(), any())).thenAnswer(invocation -> {
            Long line = invocation.getArgument(0);
            Long systemId = invocation.getArgument(1);
            List<GovernanceQueryRepository.SystemRow> rows = new ArrayList<GovernanceQueryRepository.SystemRow>();
            for (GovernanceQueryRepository.SystemRow row : estate) {
                if ((line == null || line.equals(row.getBusinessLineId()))
                        && (systemId == null || systemId.equals(row.getSystemId()))) {
                    rows.add(row);
                }
            }
            return rows;
        });
        when(repository.findProjectsInSystems(anyCollection())).thenReturn(Arrays.asList(
                project(11L, ERP), project(12L, ERP), project(21L, CRM), project(31L, PORTAL)));
        when(repository.countLedgerByProject(anyCollection(), any(), any())).thenReturn(Arrays.asList(
                //                未关闭 已确认 严重 高危 逾期 7日内 待复核 风险接受
                ledger(11L,         10,    3,    1,   6,    2,    1,     2,      1),
                ledger(12L,          5,    2,    0,   3,    0,    2,     1,      0),
                ledger(21L,        105,   26,    0,  91,    0,    0,    11,      7)));
        when(repository.findLatestSuccessfulScans(anyCollection(), any(), any())).thenReturn(Arrays.asList(
                scan(991L, 11L, LocalDateTime.of(2026, 11, 11, 0, 36),
                        "{\"completeness\":\"PARTIAL\",\"warnings\":[{\"code\":\"TAINT_QUERY_TRUNCATED\"}]}"),
                scan(992L, 12L, LocalDateTime.of(2026, 11, 12, 10, 0),
                        "{\"completeness\":\"COMPLETE\",\"warnings\":[]}"),
                // 门户：摘要写着 COMPLETE，但带查询超时告警
                scan(993L, 31L, LocalDateTime.of(2026, 11, 5, 8, 0),
                        "{\"completeness\":\"COMPLETE\",\"warnings\":[{\"code\":\"TAINT_QUERY_TIMEOUT\"}]}")));
    }

    private void stubDiff(Long projectId, Long taskId, Map<String, Object> diff, boolean baselineAvailable) {
        diff.put("baselineAvailable", baselineAvailable);
        when(findingDiffService.diffFromPrevious(projectId, taskId)).thenReturn(diff);
    }

    private static Map<String, Object> diff(int added, int fixed, int regressed) {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("added", Integer.valueOf(added));
        summary.put("fixed", Integer.valueOf(fixed));
        summary.put("regressed", Integer.valueOf(regressed));
        Map<String, Object> diff = new HashMap<String, Object>();
        diff.put("summary", summary);
        return diff;
    }

    private static GovernanceDashboardDTO.SystemRow system(GovernanceDashboardDTO dto, long systemId) {
        for (GovernanceDashboardDTO.SystemRow row : dto.getSystems()) {
            if (row.getSystemId() == systemId) {
                return row;
            }
        }
        throw new AssertionError("结果里没有系统 " + systemId);
    }

    private static List<Long> ids(List<GovernanceDashboardDTO.SystemRow> rows) {
        List<Long> ids = new ArrayList<Long>();
        for (GovernanceDashboardDTO.SystemRow row : rows) {
            ids.add(row.getSystemId());
        }
        return ids;
    }

    private static GovernanceQueryRepository.SystemRow system(long id, String name, long lineId, String lineName) {
        return new GovernanceQueryRepository.SystemRow() {
            public Long getSystemId() { return id; }
            public String getSystemName() { return name; }
            public Long getBusinessLineId() { return lineId; }
            public String getBusinessLineName() { return lineName; }
        };
    }

    private static GovernanceQueryRepository.ProjectRow project(long projectId, long systemId) {
        return new GovernanceQueryRepository.ProjectRow() {
            public Long getProjectId() { return projectId; }
            public Long getSystemId() { return systemId; }
        };
    }

    private static GovernanceQueryRepository.LedgerCountRow ledger(long projectId, int open, int confirmed,
                                                                   int criticalOpen, int highOpen, int overdue,
                                                                   int dueSoon, int pendingReverify, int riskAccepted) {
        return new GovernanceQueryRepository.LedgerCountRow() {
            public Long getProjectId() { return projectId; }
            public Long getOpenCount() { return (long) open; }
            public Long getConfirmedCount() { return (long) confirmed; }
            public Long getCriticalOpenCount() { return (long) criticalOpen; }
            public Long getHighOpenCount() { return (long) highOpen; }
            public Long getOverdueCount() { return (long) overdue; }
            public Long getDueSoonCount() { return (long) dueSoon; }
            public Long getPendingReverifyCount() { return (long) pendingReverify; }
            public Long getRiskAcceptedCount() { return (long) riskAccepted; }
        };
    }

    private static GovernanceQueryRepository.LatestScanRow scan(long taskId, long projectId, LocalDateTime endTime,
                                                                String card) {
        return new GovernanceQueryRepository.LatestScanRow() {
            public Long getTaskId() { return taskId; }
            public Long getProjectId() { return projectId; }
            public LocalDateTime getEndTime() { return endTime; }
            public LocalDateTime getStartTime() { return endTime == null ? null : endTime.minusMinutes(20); }
            public String getResultSummaryCard() { return card; }
        };
    }

    private static GovernanceQueryRepository.SummaryRow summary(long taskId, String resultSummary) {
        return new GovernanceQueryRepository.SummaryRow() {
            public Long getTaskId() { return taskId; }
            public String getResultSummary() { return resultSummary; }
        };
    }
}
