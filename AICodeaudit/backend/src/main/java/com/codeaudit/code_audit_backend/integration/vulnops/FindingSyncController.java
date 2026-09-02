package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.ProjectFindingSyncResultDto;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/integrations/vuln-ops/finding-sync")
public class FindingSyncController {

    private final VulnOpsFindingSyncService findingSyncService;

    public FindingSyncController(VulnOpsFindingSyncService findingSyncService) {
        this.findingSyncService = findingSyncService;
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() {
        Map<String, Object> body = new HashMap<>();
        body.put("configured", findingSyncService.isConfigured());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/projects/{projectId}")
    public ResponseEntity<?> syncProject(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId) {
        try {
            ProjectFindingSyncResultDto result = findingSyncService.syncProject(projectId, taskId);
            return ResponseEntity.ok(result);
        } catch (IllegalStateException ex) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(errorBody(ex.getMessage()));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(errorBody(ex.getMessage()));
        }
    }

    private Map<String, Object> errorBody(String message) {
        Map<String, Object> body = new HashMap<>();
        body.put("error", message);
        return body;
    }
}
