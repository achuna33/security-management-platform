package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.record.AgentRecordQueryService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/agent-records")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:logs:view','perm:system:ai-logs:view')")
public class AgentRecordController {
    private final AgentRecordQueryService service;

    /** Compatibility overloads for callers that invoke the controller directly. */
    public Map<String, Object> run(String runId) {
        return run(runId, null);
    }

    public Map<String, Object> messages(Long sessionId, int page, int size) {
        return messages(sessionId, null, page, size);
    }

    @GetMapping("/runs")
    public Map<String, Object> runs(@RequestParam(required = false) Long projectId,
                                   @RequestParam(required = false) Long taskId,
                                   @RequestParam(required = false) String status,
                                   @RequestParam(defaultValue = "0") int page,
                                   @RequestParam(defaultValue = "20") int size) {
        return service.listRuns(projectId, taskId, status, page, size);
    }

    @GetMapping("/runs/{runId}")
    public Map<String, Object> run(@PathVariable String runId,
                                   @RequestParam(required = false) Long projectId) {
        return projectId == null ? service.getRun(runId) : service.getRun(runId, projectId);
    }

    /** PR-5（黑板对接）：AI_MEM 扫描运行的执行黑板（相位脊柱 + 工具 + token 统计）。 */
    @GetMapping("/runs/{runId}/execution")
    public Map<String, Object> execution(@PathVariable String runId,
                                         @RequestParam(required = false) Long projectId) {
        return projectId == null ? service.execution(runId) : service.execution(runId, projectId);
    }

    @GetMapping("/runs/{runId}/events")
    public Map<String, Object> events(@PathVariable String runId,
                                     @RequestParam(required = false) Long projectId,
                                     @RequestParam(required = false) String eventType,
                                     @RequestParam(defaultValue = "0") int page,
                                     @RequestParam(defaultValue = "50") int size) {
        return projectId == null ? service.listEvents(runId, eventType, page, size)
                : service.listEvents(runId, projectId, eventType, page, size);
    }

    @GetMapping("/sessions")
    public Map<String, Object> sessions(@RequestParam(required = false) Long projectId,
                                       @RequestParam(required = false) String scene,
                                       @RequestParam(required = false) String status,
                                       @RequestParam(defaultValue = "0") int page,
                                       @RequestParam(defaultValue = "20") int size) {
        return service.listSessions(projectId, scene, status, page, size);
    }

    @GetMapping("/sessions/{sessionId}")
    public Map<String, Object> session(@PathVariable Long sessionId,
                                       @RequestParam(required = false) Long projectId) {
        return projectId == null ? service.getSession(sessionId) : service.getSession(sessionId, projectId);
    }

    @GetMapping("/sessions/{sessionId}/messages")
    public Map<String, Object> messages(@PathVariable Long sessionId,
                                      @RequestParam(required = false) Long projectId,
                                      @RequestParam(defaultValue = "0") int page,
                                      @RequestParam(defaultValue = "50") int size) {
        return projectId == null ? service.listMessages(sessionId, page, size)
                : service.listMessages(sessionId, projectId, page, size);
    }
}
