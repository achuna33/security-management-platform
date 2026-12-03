package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityAuditPathRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsApiClient;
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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * AI 校准（TODO-240 B4）：只统计「AI 结论早于人工处置」的样本；AI 用 aiVerdictOf 归一只取两类终局结论；
 * 人工方向按当前状态（confirmed/fixed=是漏洞、false_positive=不是漏洞、忽略/风险接受不计）。
 * FindingFollowUpFacts 用真实现（mock 流水仓储），人工结论的口径不被 mock 掉。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AiCalibrationServiceTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityAuditPathRepository auditPathRepository;
    @Mock
    private FindingRowEnhancer rowEnhancer;
    @Mock
    private FindingActivityLogRepository activityLogRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnOpsApiClient vulnOpsApiClient;
    @Mock
    private SystemMappingRepository systemMappingRepository;
    @Mock
    private ProjectRepository projectRepository;

    private AiCalibrationService service;

    /** 相对「现在」的小时偏移，保证样本都落在缺省 30 天窗口内。 */
    private static LocalDateTime hoursAgo(long hours) {
        return LocalDateTime.now().minusHours(hours);
    }

    private final Map<Long, Object[]> lightRows = new LinkedHashMap<Long, Object[]>();
    private final Map<Long, LocalDateTime> auditTimes = new LinkedHashMap<Long, LocalDateTime>();
    /** 流水行（findingId, projectId, createdAt, action, afterJson）。 */
    private final List<Object[]> conclusionLogs = new ArrayList<Object[]>();
    private final Map<Long, FindingSnapshotFacts> snapshotFacts = new HashMap<Long, FindingSnapshotFacts>();

    @BeforeEach
    void setUp() {
        FindingFollowUpFacts followUpFacts = new FindingFollowUpFacts(activityLogRepository,
                auditTaskRepository, vulnOpsApiClient, systemMappingRepository, projectRepository,
                new ObjectMapper());
        service = new AiCalibrationService(projectFindingRepository, auditPathRepository,
                rowEnhancer, followUpFacts, new ObjectMapper());
        // 存根在调用时读取累积的样本集（同测试方法内先后登记 ai()/human() 不需要固定顺序）
        lenient().when(projectFindingRepository.findLightRowsByProjectId(PROJECT_ID))
                .thenAnswer(invocation -> new ArrayList<Object[]>(lightRows.values()));
        lenient().when(auditPathRepository.findLatestAuditPathTimesByFindingId(PROJECT_ID))
                .thenAnswer(invocation -> {
                    List<Object[]> rows = new ArrayList<Object[]>();
                    for (Map.Entry<Long, LocalDateTime> entry : auditTimes.entrySet()) {
                        rows.add(new Object[]{entry.getKey(), Timestamp.valueOf(entry.getValue())});
                    }
                    return rows;
                });
        lenient().when(activityLogRepository.findStatusChangeLogsByProjectIds(anyCollection()))
                .thenAnswer(invocation -> conclusionLogs);
        lenient().when(rowEnhancer.snapshotFacts(anyCollection()))
                .thenAnswer(invocation -> snapshotFacts);
    }

    @Test
    void agreesAndDisagreementsAreCountedSeparately_rateIsNullBelowThirtySamples() {
        ai(1L, "存在漏洞！", hoursAgo(100));
        human(1L, "confirmed", hoursAgo(50));
        ai(2L, "不是漏洞！", hoursAgo(100));
        human(2L, "confirmed", hoursAgo(50));
        // ignored 不是真伪判断：不计入样本
        ai(3L, "存在漏洞！", hoursAgo(100));
        human(3L, "ignored", hoursAgo(50));

        Map<String, Object> body = service.calibration(PROJECT_ID, null);

        assertEquals(30, body.get("minSamples"));
        assertEquals(Integer.valueOf(30), body.get("windowDays"));
        Map<?, ?> overall = (Map<?, ?>) body.get("overall");
        assertEquals(2, overall.get("samples"));
        assertEquals(1, overall.get("agree"));
        assertNull(overall.get("rate"), "样本 < 30：不给比例（前端显示「样本不足」）");
        Map<?, ?> byVerdict = (Map<?, ?>) body.get("byVerdict");
        assertEquals(1, ((Map<?, ?>) byVerdict.get("vulnerable")).get("samples"));
        assertEquals(1, ((Map<?, ?>) byVerdict.get("vulnerable")).get("agree"));
        assertEquals(1, ((Map<?, ?>) byVerdict.get("not_vulnerable")).get("samples"));
        assertEquals(0, ((Map<?, ?>) byVerdict.get("not_vulnerable")).get("agree"));
    }

    @Test
    void nonTerminalOrUnauditedOrLaterAiConclusionsAreNotSamples() {
        // AI 结论不是终局（需要人工复核）
        ai(1L, "还不确定，需要人工复核", hoursAgo(100));
        human(1L, "confirmed", hoursAgo(50));
        // 未审计（结论为空）
        ai(2L, "", hoursAgo(100));
        human(2L, "confirmed", hoursAgo(50));
        // AI 结论不早于人工结论
        ai(3L, "存在漏洞！", hoursAgo(10));
        human(3L, "confirmed", hoursAgo(50));
        // 没有审计路径时间（AI 时间取不到）
        lightRows.put(4L, light(4L, "confirmed", "存在漏洞！"));
        human(4L, "confirmed", hoursAgo(50));

        Map<String, Object> body = service.calibration(PROJECT_ID, null);
        assertEquals(0, ((Map<?, ?>) body.get("overall")).get("samples"));
    }

    @Test
    void windowFiltersByHumanConclusionTime_andTypeComesFromSnapshotFacts() {
        // 窗口外的人工结论：不计
        ai(1L, "存在漏洞！", hoursAgo(1000));
        human(1L, "fixed", hoursAgo(1000));
        // 窗口内：fixed 与 confirmed 同向（都是「是漏洞」）
        ai(2L, "存在漏洞！", hoursAgo(100));
        human(2L, "fixed", hoursAgo(50));
        snapshotFacts.put(2L, new FindingSnapshotFacts(2L, 1002L, "SQL_INJECTION",
                "PROVEN", Boolean.TRUE, 0.9, "added", 1, false));

        Map<String, Object> body = service.calibration(PROJECT_ID, 30);
        assertEquals(1, ((Map<?, ?>) body.get("overall")).get("samples"));
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> byType = (List<Map<?, ?>>) body.get("byType");
        assertEquals(1, byType.size());
        assertEquals("SQL_INJECTION", byType.get(0).get("type"));
    }

    @Test
    void typeWithoutSnapshotFallsBackToTitleRule_thenUnknown() {
        ai(1L, "存在漏洞！", hoursAgo(100));
        human(1L, "confirmed", hoursAgo(50));
        // 标题带「类.方法:L行.类型」形态 → ruleOfTitle 取类名
        lightRows.put(1L, light(1L, "confirmed", "存在漏洞！", "OrderController.query:L12.SQL注入"));
        ai(2L, "不是漏洞！", hoursAgo(100));
        human(2L, "false_positive", hoursAgo(50));
        // 标题为空：无类型码也无标题可解析 → UNKNOWN
        Object[] row2 = lightRows.get(2L);
        row2[6] = "";

        Map<String, Object> body = service.calibration(PROJECT_ID, null);
        @SuppressWarnings("unchecked")
        List<Map<?, ?>> byType = (List<Map<?, ?>>) body.get("byType");
        assertEquals(2, byType.size());
        assertEquals("OrderController", byType.get(0).get("type"), "退回标题解析（与修复点聚合同款）");
        assertEquals("UNKNOWN", byType.get(1).get("type"), "标题也没有：UNKNOWN");
    }

    @Test
    void rateAppearsOnceSamplesReachThirty() {
        long id = 1;
        for (int i = 0; i < 30; i++) {
            ai(id, "存在漏洞！", hoursAgo(100));
            human(id, "confirmed", hoursAgo(50));
            id++;
        }
        Map<String, Object> body = service.calibration(PROJECT_ID, null);
        Map<?, ?> overall = (Map<?, ?>) body.get("overall");
        assertEquals(30, overall.get("samples"));
        assertEquals(Double.valueOf(1.0), overall.get("rate"));
    }

    /* ═══════════════════ 登记工具 ═══════════════════ */

    /** AI 终局结论 + 审计路径时间。 */
    private void ai(Long findingId, String conclusion, LocalDateTime aiTime) {
        lightRows.put(findingId, light(findingId, "confirmed", conclusion));
        if (aiTime != null) {
            auditTimes.put(findingId, aiTime);
        }
    }

    /** 第一条人工结论（status_change 流水，after.status 即处置状态）。 */
    private void human(Long findingId, String status, LocalDateTime time) {
        Object[] row = lightRows.get(findingId);
        if (row == null) {
            row = light(findingId, status, null);
            lightRows.put(findingId, row);
        } else {
            row[1] = status;
        }
        conclusionLogs.add(new Object[]{findingId, PROJECT_ID, Timestamp.valueOf(time),
                "status_change", "{\"status\":\"" + status + "\"}"});
    }

    /** 轻量投影行（列序同 findLightRowsByProjectId，12 列）。 */
    private static Object[] light(Long findingId, String status, String conclusion) {
        return light(findingId, status, conclusion, null);
    }

    private static Object[] light(Long findingId, String status, String conclusion, String title) {
        return new Object[]{findingId, status, null, conclusion, null, "HIGH",
                title != null ? title : "SQL 注入", "AVUL-SAST-" + findingId, null, null, null, null};
    }
}
