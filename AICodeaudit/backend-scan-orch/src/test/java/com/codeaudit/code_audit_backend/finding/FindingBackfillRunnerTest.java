package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.repository.AuditTaskIdProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

import java.util.Collections;

import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class FindingBackfillRunnerTest {

    @Test
    void runUsesIdProjectionInsteadOfFullEntities() throws Exception {
        FindingRegistryProperties properties = new FindingRegistryProperties();
        properties.setRegistryEnabled(true);
        properties.setBackfillOnStartup(true);
        FindingBackfillService backfillService = mock(FindingBackfillService.class);
        AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);
        AuditTaskIdProjection row = mock(AuditTaskIdProjection.class);
        when(row.getId()).thenReturn(9L);
        when(row.getProjectId()).thenReturn(3L);
        when(taskRepository.findIdsByStatusIn(anyList()))
                .thenReturn(Collections.singletonList(row));

        FindingBackfillRunner runner = new FindingBackfillRunner(properties, backfillService, taskRepository);
        runner.run(new DefaultApplicationArguments(new String[0]));

        verify(backfillService).backfillProject(3L, 9L);
        verify(taskRepository, never()).findByStatusIn(anyList());
        verify(taskRepository, never()).findAll();
    }
}
