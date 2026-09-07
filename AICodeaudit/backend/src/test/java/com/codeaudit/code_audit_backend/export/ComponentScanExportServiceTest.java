package com.codeaudit.code_audit_backend.export;

import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ComponentScanExportServiceTest {

    @Mock
    private ComponentScanQueryService componentScanQueryService;

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Test
    void exportUsesChineseCsvHeaders() {
        ComponentScanExportService service =
                new ComponentScanExportService(componentScanQueryService, auditTaskRepository);

        AuditTask task = new AuditTask();
        task.setId(1L);
        task.setStatus(AuditTask.TaskStatus.success);
        task.setProject(new Project());
        when(auditTaskRepository.findById(eq(1L))).thenReturn(Optional.of(task));

        Map<String, Object> component = new HashMap<String, Object>();
        component.put("ecosystem", "Maven");
        component.put("packageName", "org.example:demo");
        component.put("version", "1.0.0");
        component.put("scope", "compile");
        component.put("direct", Boolean.TRUE);
        component.put("versionResolved", Boolean.TRUE);
        component.put("resolutionSource", "manifest");
        component.put("sourcePath", "pom.xml");
        component.put("reachable", Boolean.TRUE);

        Map<String, Object> scan = new HashMap<String, Object>();
        scan.put("components", Collections.singletonList(component));
        when(componentScanQueryService.getProjectComponentScan(eq(1L), any(), eq("all"))).thenReturn(scan);

        ComponentScanExportService.ExportPayload payload = service.export(1L, null, "csv", "all");
        String csv = new String(payload.getBody(), java.nio.charset.StandardCharsets.UTF_8);

        assertTrue(csv.startsWith("组件生态,组件名称,组件版本,依赖范围,是否直接依赖"));
    }
}
