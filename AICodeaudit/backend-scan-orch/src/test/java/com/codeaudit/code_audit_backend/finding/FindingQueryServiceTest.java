package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 台账 DTO 透出落点：lastSeenLocation（JSON）解析为 lastSeenFile / lastSeenLine / lastSeenMethod，
 * 「疑似已修复」待复核列表据此显示位置。JSON 编解码走真实的 FindingTaskPresenceService，不 mock。
 */
@ExtendWith(MockitoExtension.class)
class FindingQueryServiceTest {

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingCommentRepository findingCommentRepository;
    @Mock
    private FindingActivityLogRepository findingActivityLogRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private FindingTaskPresenceRepository presenceRepository;

    private FindingQueryService service;

    @BeforeEach
    void setUp() {
        service = new FindingQueryService(projectFindingRepository, findingCommentRepository,
                findingActivityLogRepository, projectService,
                new FindingTaskPresenceService(presenceRepository, new ObjectMapper()));
    }

    @Test
    void toDto_exposesSastLastSeenLocation() {
        ProjectFinding finding = finding("{\"kind\":\"sast\","
                + "\"file\":\"src/main/java/com/example/UserController.java\","
                + "\"line\":42,\"methodName\":\"getUser\",\"columnNumber\":13,"
                + "\"type\":\"SQL_INJECTION\",\"rule\":\"sast-sqli\"}");

        ProjectFindingDTO dto = service.toDto(finding);

        assertEquals("src/main/java/com/example/UserController.java", dto.getLastSeenFile());
        assertEquals("42", dto.getLastSeenLine());
        assertEquals("getUser", dto.getLastSeenMethod());
    }

    @Test
    void toDto_acceptsLineNumberStoredAsText() {
        // line 在 JSON 里可能是字符串而非数字，统一透出为字符串
        ProjectFinding finding = finding("{\"kind\":\"sast\",\"file\":\"a.go\",\"line\":\"17\",\"methodName\":\"handler\"}");

        ProjectFindingDTO dto = service.toDto(finding);

        assertEquals("a.go", dto.getLastSeenFile());
        assertEquals("17", dto.getLastSeenLine());
        assertEquals("handler", dto.getLastSeenMethod());
    }

    @Test
    void toDto_leavesLocationFieldsNullWhenSnapshotMissing() {
        // 巡检行或旧数据没有位置快照：三个落点字段为 null，其余字段照常透出
        for (String location : new String[]{null, "", "   "}) {
            ProjectFindingDTO dto = service.toDto(finding(location));

            assertNull(dto.getLastSeenFile(), "location=" + location);
            assertNull(dto.getLastSeenLine(), "location=" + location);
            assertNull(dto.getLastSeenMethod(), "location=" + location);
            assertEquals(21L, dto.getId());
            assertEquals(7L, dto.getProjectId());
            assertEquals("sast", dto.getKind());
            assertEquals("open", dto.getStatus());
            assertEquals("SQL 注入", dto.getTitle());
            assertEquals(Integer.valueOf(2), dto.getOccurrenceCount());
            assertEquals("AVUL-SAST-00000001", dto.getVulnNo());
        }
    }

    @Test
    void toDto_leavesFileNullForScaLocation() {
        // SCA 行的位置快照是组件坐标，没有源码文件落点
        ProjectFinding finding = finding("{\"kind\":\"sca\",\"vulnId\":\"CVE-2021-0001\",\"ecosystem\":\"maven\","
                + "\"packageName\":\"org.example:lib\",\"version\":\"1.0.0\"}");
        finding.setKind("sca");

        ProjectFindingDTO dto = service.toDto(finding);

        assertNull(dto.getLastSeenFile());
        assertNull(dto.getLastSeenLine());
        assertNull(dto.getLastSeenMethod());
        assertEquals("sca", dto.getKind());
        assertEquals("AVUL-SAST-00000001", dto.getVulnNo());
    }

    @Test
    void toDto_toleratesMissingPresenceService() {
        // 与 absenceEvidence 一段同款判空：presenceService 缺席时不解析位置，也不抛 NPE
        FindingQueryService bare = new FindingQueryService(projectFindingRepository, findingCommentRepository,
                findingActivityLogRepository, projectService, null);

        ProjectFindingDTO dto = bare.toDto(finding("{\"kind\":\"sast\",\"file\":\"A.java\",\"line\":1,\"methodName\":\"run\"}"));

        assertNull(dto.getLastSeenFile());
        assertNull(dto.getLastSeenLine());
        assertNull(dto.getLastSeenMethod());
        assertEquals(21L, dto.getId());
    }

    private static ProjectFinding finding(String lastSeenLocation) {
        Project project = new Project();
        project.setId(7L);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(21L);
        finding.setProject(project);
        finding.setKind("sast");
        finding.setFingerprint("fp-21");
        finding.setStatus("open");
        finding.setTitle("SQL 注入");
        finding.setOccurrenceCount(2);
        finding.setVulnNo("AVUL-SAST-00000001");
        finding.setLastSeenLocation(lastSeenLocation);
        return finding;
    }
}
