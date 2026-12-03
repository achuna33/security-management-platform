package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.finding.FindingDiffService.FindingDiffException;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 版本对比的行信息补全（结果体验重做 §7.4）：added / fixed / regressed 的每行按行里的 findingId
 * 从台账补统一编号与中文名；台账索引只批量取一次，不逐行回查。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FindingDiffServiceRowIdentityTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private SecurityAgentFindingRepository securityAgentFindingRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingActivityLogRepository findingActivityLogRepository;
    @Mock
    private FindingTaskPresenceService presenceService;

    private FindingDiffService findingDiffService;

    @BeforeEach
    void setUp() {
        findingDiffService = new FindingDiffService(new FindingFingerprintService(), vulnerabilityRepository,
                componentVulnerabilityRepository, securityAgentFindingRepository, projectFindingRepository,
                auditTaskRepository, findingActivityLogRepository, new ObjectMapper(),
                new FindingDiffResultCache(true, 60, 100), presenceService);
        when(securityAgentFindingRepository.findByAuditTaskIdOrderByIdAsc(any()))
                .thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(any())).thenReturn(Collections.emptyList());
    }

    @Test
    @SuppressWarnings("unchecked")
    void addedRowsCarryVulnNoAndTitleFromTheLedger() {
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(successTask(10L)));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(successTask(30L)));
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.<Vulnerability>emptyList());
        Vulnerability row = new Vulnerability();
        row.setId(300L);
        row.setProject(successTask(30L).getProject());
        row.setFindingId(900L);
        row.setStatus("open");
        row.setDiffStatus("added");
        row.setType("SQL_INJECTION");
        row.setFile("src/main/java/UserService.java");
        row.setMethodName("findByName");
        row.setSeverity("HIGH");
        row.setName("SQL 注入");
        when(vulnerabilityRepository.findByAuditTaskId(30L)).thenReturn(Collections.singletonList(row));
        ProjectFinding ledger = new ProjectFinding();
        ledger.setId(900L);
        ledger.setVulnNo("AVUL-SAST-00000900");
        ledger.setTitle("SQL 注入:UserService.findByName");
        ledger.setStatus("open");
        when(projectFindingRepository.findAllById(any())).thenReturn(Collections.singletonList(ledger));
        when(findingActivityLogRepository.findByAuditTaskId(30L)).thenReturn(Collections.emptyList());

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        Map<String, Object> added = ((List<Map<String, Object>>) result.get("added")).get(0);
        assertEquals(900L, added.get("findingId"));
        assertEquals("AVUL-SAST-00000900", added.get("vulnNo"));
        assertEquals("SQL 注入:UserService.findByName", added.get("title"));
        // 台账索引整次对比只批量取一次：added / fixed / regressed / changes 共用同一批行对象
        verify(projectFindingRepository, times(1)).findAllById(any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void rowsWithoutAFindableLedgerEntryKeepNoIdentity() {
        when(auditTaskRepository.findById(10L)).thenReturn(Optional.of(successTask(10L)));
        when(auditTaskRepository.findById(30L)).thenReturn(Optional.of(successTask(30L)));
        Vulnerability baseRow = new Vulnerability();
        baseRow.setId(200L);
        baseRow.setProject(successTask(10L).getProject());
        baseRow.setFindingId(777L);
        baseRow.setStatus("open");
        baseRow.setType("SQL_INJECTION");
        baseRow.setFile("src/main/java/UserService.java");
        baseRow.setMethodName("findByName");
        baseRow.setSeverity("HIGH");
        baseRow.setName("SQL 注入");
        when(vulnerabilityRepository.findByAuditTaskId(10L)).thenReturn(Collections.singletonList(baseRow));
        when(vulnerabilityRepository.findByAuditTaskId(30L)).thenReturn(Collections.<Vulnerability>emptyList());
        // 行指向的台账已不在：不补，也不报错
        when(projectFindingRepository.findAllById(any())).thenReturn(Collections.<ProjectFinding>emptyList());

        Map<String, Object> result = findingDiffService.diff(PROJECT_ID, 10L, 30L);

        List<Map<String, Object>> fixed = (List<Map<String, Object>>) result.get("fixed");
        assertEquals(1, fixed.size());
        assertEquals(777L, fixed.get(0).get("findingId"));
        assertNull(fixed.get(0).get("vulnNo"));
        assertNull(fixed.get(0).get("title"));
    }

    @Test
    void diffErrorsStillCarryTheirOriginalStatusCodes() {
        FindingDiffException missing = org.junit.jupiter.api.Assertions.assertThrows(FindingDiffException.class,
                () -> findingDiffService.diff(PROJECT_ID, 10L, 10L));
        assertEquals(400, missing.getStatus());
    }

    private static AuditTask successTask(Long id) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setStatus(AuditTask.TaskStatus.success);
        task.setEngine("INTERNAL");
        return task;
    }
}
