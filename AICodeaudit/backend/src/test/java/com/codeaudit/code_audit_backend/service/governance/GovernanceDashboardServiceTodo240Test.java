package com.codeaudit.code_audit_backend.service.governance;

import com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO;
import com.codeaudit.code_audit_backend.finding.AiCalibrationService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.GovernanceQueryRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 治理面板的 TODO-240 增量（B6）：totals 的 firstConclusionMedianHours / pendingNotify /
 * pendingRetest / aiAgreement——全部走有界聚合（一条 group by），样本不足 30 时一致率为 null。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class GovernanceDashboardServiceTodo240Test {

    private static final Long SYSTEM_ID = 20L;
    private static final Long PROJECT_1 = 1L;
    private static final Long PROJECT_2 = 2L;

    @Mock
    private GovernanceQueryRepository repository;
    @Mock
    private BusinessLineRepository businessLineRepository;
    @Mock
    private FindingDiffService findingDiffService;
    @Mock
    private FindingFollowUpFacts followUpFacts;
    @Mock
    private AiCalibrationService aiCalibrationService;
    @Mock
    private ProjectFindingRepository projectFindingRepository;

    private GovernanceDashboardService service;

    /** 全部时间都以它为基准（一次取定），保证 ChronoUnit.HOURS 的整数时延不受 sub-second 漂移影响。 */
    private static final LocalDateTime BASE = LocalDateTime.now().withNano(0);

    @BeforeEach
    void setUp() {
        service = new GovernanceDashboardService(repository, businessLineRepository, findingDiffService,
                followUpFacts, aiCalibrationService, projectFindingRepository);
        // 范围：1 个系统、2 个项目；台账计数与最近扫描为空（不参与本组断言）
        lenient().when(repository.findSystemsInScope(isNull(), isNull()))
                .thenReturn(Collections.singletonList(systemRow()));
        lenient().when(repository.findProjectsInSystems(anyCollection()))
                .thenReturn(Arrays.asList(projectRow(PROJECT_1), projectRow(PROJECT_2)));
        lenient().when(repository.countLedgerByProject(anyCollection(), eq(java.time.LocalDate.now()),
                eq(java.time.LocalDate.now().plusDays(7))))
                .thenReturn(Collections.<GovernanceQueryRepository.LedgerCountRow>emptyList());
        lenient().when(repository.findLatestSuccessfulScans(anyCollection(),
                eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN)))
                .thenReturn(Collections.<GovernanceQueryRepository.LatestScanRow>emptyList());
        // 「待你处理」相关的跨项目事实
        lenient().when(followUpFacts.pendingRetestCount(anyCollection())).thenReturn(47);
        Map<Long, Boolean> notify = new HashMap<Long, Boolean>();
        notify.put(PROJECT_1, Boolean.TRUE);
        notify.put(PROJECT_2, Boolean.FALSE);
        lenient().when(followUpFacts.notifyApplicableByProjects(anyCollection())).thenReturn(notify);
        Map<Long, Map<Long, LocalDateTime>> conclusions = new HashMap<Long, Map<Long, LocalDateTime>>();
        Map<Long, LocalDateTime> p1 = new HashMap<Long, LocalDateTime>();
        p1.put(101L, BASE.minusHours(5));
        Map<Long, LocalDateTime> p2 = new HashMap<Long, LocalDateTime>();
        p2.put(201L, BASE.minusHours(7));
        conclusions.put(PROJECT_1, p1);
        conclusions.put(PROJECT_2, p2);
        lenient().when(followUpFacts.firstManualConclusionTimes(anyCollection())).thenReturn(conclusions);
    }

    @Test
    void totalsCarryPendingNotifyPendingRetestAndAiAgreement() {
        // 待通报：项目 1 有 3 条已确认未 synced；项目 2 的 5 条不能通报（映射未确认）不计
        when(repository.countConfirmedNotSyncedByProject(anyCollection()))
                .thenReturn(Arrays.asList(countRow(PROJECT_1, 3L), countRow(PROJECT_2, 5L)));
        // 首次出现：101 出现于 11 小时前（结论 5 小时前 → 6 小时）、201 出现于 9 小时前（结论 7 小时前 → 2 小时）
        when(projectFindingRepository.findIdAndFirstSeenByProjectIdIn(anyCollection()))
                .thenReturn(Arrays.asList(
                        row(101L, BASE.minusHours(11)),
                        row(201L, BASE.minusHours(9))));
        // 一致率：40 样本 32 一致 → 0.8
        when(aiCalibrationService.overall(anyCollection(), eq(30)))
                .thenReturn(new AiCalibrationService.Overall(40, 32));

        GovernanceDashboardDTO.Totals totals = service.get(null, null).getTotals();

        assertEquals(Integer.valueOf(3), totals.getPendingNotify(), "只有能通报的项目才计入待通报");
        assertEquals(Integer.valueOf(47), totals.getPendingRetest());
        assertEquals(Double.valueOf(4.0), totals.getFirstConclusionMedianHours(),
                "时延样本 [6, 2] 的中位数 = 4 小时");
        assertEquals(40, totals.getAiAgreement().getSamples());
        assertEquals(32, totals.getAiAgreement().getAgree());
        assertEquals(Double.valueOf(0.8), totals.getAiAgreement().getRate());
    }

    @Test
    void missingSamplesYieldNullMedianAndNullRate() {
        when(repository.countConfirmedNotSyncedByProject(anyCollection()))
                .thenReturn(Collections.<GovernanceQueryRepository.ProjectCountRow>emptyList());
        when(projectFindingRepository.findIdAndFirstSeenByProjectIdIn(anyCollection()))
                .thenReturn(Collections.<Object[]>emptyList());
        when(aiCalibrationService.overall(anyCollection(), eq(30)))
                .thenReturn(new AiCalibrationService.Overall(12, 10));

        GovernanceDashboardDTO.Totals totals = service.get(null, null).getTotals();

        assertEquals(Integer.valueOf(0), totals.getPendingNotify());
        assertNull(totals.getFirstConclusionMedianHours(), "无样本：null，不补 0");
        assertEquals(12, totals.getAiAgreement().getSamples());
        assertNull(totals.getAiAgreement().getRate(), "样本 < 30：不显示比例");
    }

    /* ═══════════════════ 工具 ═══════════════════ */

    private static GovernanceQueryRepository.SystemRow systemRow() {
        return new GovernanceQueryRepository.SystemRow() {
            @Override
            public Long getSystemId() {
                return SYSTEM_ID;
            }

            @Override
            public String getSystemName() {
                return "订单系统";
            }

            @Override
            public Long getBusinessLineId() {
                return null;
            }

            @Override
            public String getBusinessLineName() {
                return null;
            }
        };
    }

    private static GovernanceQueryRepository.ProjectRow projectRow(Long projectId) {
        return new GovernanceQueryRepository.ProjectRow() {
            @Override
            public Long getProjectId() {
                return projectId;
            }

            @Override
            public Long getSystemId() {
                return SYSTEM_ID;
            }
        };
    }

    private static GovernanceQueryRepository.ProjectCountRow countRow(Long projectId, Long count) {
        return new GovernanceQueryRepository.ProjectCountRow() {
            @Override
            public Long getProjectId() {
                return projectId;
            }

            @Override
            public Long getCnt() {
                return count;
            }
        };
    }

    private static Object[] row(Long findingId, LocalDateTime firstSeenAt) {
        return new Object[]{findingId, Timestamp.valueOf(firstSeenAt)};
    }
}
