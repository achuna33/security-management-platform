package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingAiSyncServiceTest {

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private FindingAiSuggestionMapper suggestionMapper;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingActivityService findingActivityService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;

    private FindingAiSyncService service;

    @BeforeEach
    void setUp() {
        service = new FindingAiSyncService(
                properties,
                suggestionMapper,
                projectFindingRepository,
                findingActivityService,
                findingDiffResultCache);
    }

    @Test
    void autoAppliedStatusInvalidatesProjectDiffCache() {
        Project project = new Project();
        project.setId(7L);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(11L);
        finding.setProject(project);
        finding.setStatus(FindingStatus.OPEN.getValue());

        when(properties.isAiAutoApplySuggestion()).thenReturn(true);
        when(suggestionMapper.suggestStatus("fixed", "confirmed"))
                .thenReturn(FindingStatus.FIXED.getValue());
        when(findingActivityService.snapshotFinding(finding))
                .thenReturn(Collections.<String, Object>emptyMap());
        when(projectFindingRepository.save(any(ProjectFinding.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        service.syncAiAuditResult(finding, "confirmed", "fixed", "ai");

        verify(findingDiffResultCache).invalidateProjectAfterCommit(7L);
    }
}
