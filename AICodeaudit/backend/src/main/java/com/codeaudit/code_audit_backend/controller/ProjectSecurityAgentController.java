package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.SecurityAgentRunService;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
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
@RequestMapping("/api/projects/{projectId}/security-agent")
@RequiredArgsConstructor
public class ProjectSecurityAgentController {

    private final SecurityAgentRunService runService;

    @PostMapping("/runs")
    @PreAuthorize("@securityAgentAuthorizationService.canRun(#projectId, authentication)")
    public ResponseEntity<SecurityAgentRun> startRun(
            @PathVariable Long projectId,
            @RequestParam Long auditTaskId,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        return ResponseEntity.ok(runService.startForAuditTask(projectId, auditTaskId, force));
    }

    @GetMapping("/runs")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<List<SecurityAgentRun>> listRuns(@PathVariable Long projectId) {
        return ResponseEntity.ok(runService.listRuns(projectId));
    }

    @GetMapping("/runs/{runId}")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<SecurityAgentRun> getRun(
            @PathVariable Long projectId,
            @PathVariable Long runId) {
        return ResponseEntity.ok(runService.getRun(projectId, runId));
    }

    @GetMapping("/runs/{runId}/findings")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<List<SecurityAgentFinding>> listRunFindings(
            @PathVariable Long projectId,
            @PathVariable Long runId) {
        return ResponseEntity.ok(runService.listFindings(projectId, runId));
    }

    @GetMapping("/findings/{findingId}/evidence")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<List<SecurityAgentFinding>> listFindingEvidence(
            @PathVariable Long projectId,
            @PathVariable Long findingId) {
        return ResponseEntity.ok(runService.listFindingEvidence(projectId, findingId));
    }

    @GetMapping("/runs/{runId}/verify-jobs")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<List<SecurityAgentVerifyJobRecord>> listVerifyJobs(
            @PathVariable Long projectId,
            @PathVariable Long runId) {
        return ResponseEntity.ok(runService.listVerifyJobs(projectId, runId));
    }

    @GetMapping("/verify-jobs/{jobId}")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<SecurityAgentVerifyJobRecord> getVerifyJob(
            @PathVariable Long projectId,
            @PathVariable Long jobId) {
        return ResponseEntity.ok(runService.getVerifyJob(projectId, jobId));
    }

    @GetMapping("/verify-jobs/{jobId}/results")
    @PreAuthorize("@securityAgentAuthorizationService.canView(#projectId, authentication)")
    public ResponseEntity<List<SecurityAgentVerificationResultRecord>> listVerifyResults(
            @PathVariable Long projectId,
            @PathVariable Long jobId) {
        return ResponseEntity.ok(runService.listVerifyResults(projectId, jobId));
    }

    @PostMapping("/verify-jobs/{jobId}/retry")
    @PreAuthorize("@securityAgentAuthorizationService.canVerify(#projectId, authentication)")
    public ResponseEntity<SecurityAgentVerifyJobRecord> retryVerifyJob(
            @PathVariable Long projectId,
            @PathVariable Long jobId) {
        return ResponseEntity.ok(runService.retryVerifyJob(projectId, jobId));
    }
}
