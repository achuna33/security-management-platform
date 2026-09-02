package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectGraphMutationGuardTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Test
    void rejectsConcurrentMutationForSameProject() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        ExecutorService executor = Executors.newSingleThreadExecutor();

        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L);
        try {
            Future<?> competingAcquire = executor.submit(
                    () -> assertThrows(IllegalStateException.class, () -> guard.acquireProject(7L)));
            competingAcquire.get(5, TimeUnit.SECONDS);
        } finally {
            first.close();
            executor.shutdownNow();
        }

        assertDoesNotThrow(() -> {
            ProjectGraphMutationGuard.Lease second = guard.acquireProject(7L);
            second.close();
        });
    }

    @Test
    void rejectsProjectClearWhenScanIsActive() {
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(7L), anyList()))
                .thenReturn(true);

        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);

        assertThrows(IllegalStateException.class, () -> guard.assertProjectIdle(7L));
    }

    @Test
    void rejectsAllClearWhenAnyScanIsActive() {
        when(auditTaskRepository.findByStatusIn(anyList()))
                .thenReturn(Collections.<AuditTask>singletonList(null));

        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);

        assertThrows(IllegalStateException.class, guard::acquireAll);
    }
}
