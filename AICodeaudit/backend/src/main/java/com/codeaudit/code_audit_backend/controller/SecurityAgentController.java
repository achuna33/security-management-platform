package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.SecurityAgentRunService;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/security-agent")
@PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
@RequiredArgsConstructor
public class SecurityAgentController {

    private final SecurityAgentRunService runService;

    @PostMapping("/runs")
    public ResponseEntity<SecurityAgentRun> startRun(
            @RequestParam Long auditTaskId,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        return ResponseEntity.ok(runService.startForAuditTask(auditTaskId, force));
    }

    @GetMapping("/runs/{runId}")
    public ResponseEntity<SecurityAgentRun> getRun(@PathVariable Long runId) {
        return ResponseEntity.ok(runService.getRun(runId));
    }

    @GetMapping("/runs")
    public ResponseEntity<List<SecurityAgentRun>> listRuns(@RequestParam Long projectId) {
        return ResponseEntity.ok(runService.listRuns(projectId));
    }

    @GetMapping("/runs/{runId}/findings")
    public ResponseEntity<List<SecurityAgentFinding>> listRunFindings(@PathVariable Long runId) {
        return ResponseEntity.ok(runService.listFindings(runId));
    }

    @GetMapping("/findings/{findingId}/evidence")
    public ResponseEntity<List<SecurityAgentFinding>> listFindingEvidence(@PathVariable Long findingId) {
        return ResponseEntity.ok(runService.listFindingEvidence(findingId));
    }
}
