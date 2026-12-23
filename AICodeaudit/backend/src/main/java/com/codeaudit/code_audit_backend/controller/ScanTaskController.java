package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.dto.ScanTaskCreateRequest;
import com.codeaudit.code_audit_backend.scan.ScanArtifactIngestService;
import com.codeaudit.code_audit_backend.scan.ScanPipelineService;
import com.codeaudit.code_audit_backend.scan.ScanTaskCreateResult;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.service.CallGraphSettingsService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/scan-tasks")
@RequiredArgsConstructor
public class ScanTaskController {

    private final ScanPipelineService scanPipelineService;
    private final ScanArtifactIngestService scanArtifactIngestService;
    private final CallGraphSettingsService callGraphSettingsService;
    private final ProjectScanModeService projectScanModeService;

    @GetMapping("/defaults")
    public ResponseEntity<?> getScanDefaults(@RequestParam(required = false) Long projectId) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("globalDefaultScanMode", callGraphSettingsService.getSettings().getDefaultScanMode());
        if (projectId != null) {
            body.put("defaultScanMode", projectScanModeService.getProjectDefaultScanMode(projectId));
            body.put("effectiveScanMode", projectScanModeService.resolveEffectiveScanMode(projectId, null));
            body.put("firstScan", projectScanModeService.isFirstScan(projectId));
        } else {
            body.put("defaultScanMode", callGraphSettingsService.getSettings().getDefaultScanMode());
        }
        return ResponseEntity.ok(body);
    }

    @PostMapping
    public ResponseEntity<?> createScanTask(
            @RequestBody ScanTaskCreateRequest request,
            @RequestParam(required = false, defaultValue = "false") boolean force) {
        try {
            if (request.getForce() == null && force) {
                request.setForce(true);
            }
            return buildCreateResponse(scanPipelineService.createScanTaskResult(request));
        } catch (IllegalArgumentException | IllegalStateException ex) {
            return badRequest(ex.getMessage());
        } catch (Exception ex) {
            return serverError("创建扫描任务失败: " + ex.getMessage());
        }
    }

    /**
     * CI 推荐入口：上传制品并创建扫描任务（multipart）。
     */
    @PostMapping("/ingest")
    public ResponseEntity<?> ingestScanTask(
            @RequestParam("file") MultipartFile file,
            @RequestParam("projectId") Long projectId,
            @RequestParam("revision") String revision,
            @RequestParam(value = "engine", required = false) String engine,
            @RequestParam(value = "name", required = false) String name,
            @RequestParam(value = "timeoutSeconds", required = false) Integer timeoutSeconds,
            @RequestParam(value = "overwrite", required = false) Boolean overwrite,
            @RequestParam(value = "skipCallGraph", required = false) Boolean skipCallGraph,
            @RequestParam(value = "contentSha256", required = false) String contentSha256,
            @RequestParam(value = "force", required = false, defaultValue = "false") boolean force,
            @RequestParam(value = "scanMode", required = false) String scanMode,
            @RequestParam(value = "baseTaskId", required = false) Long baseTaskId,
            @RequestParam(value = "baseRevision", required = false) String baseRevision,
            @RequestParam(value = "branchName", required = false) String branchName,
            @RequestParam(value = "parentRevision", required = false) String parentRevision,
            @RequestParam(value = "parentTaskId", required = false) Long parentTaskId,
            @RequestParam(value = "changedFiles", required = false) java.util.List<String> changedFiles) {
        try {
            ScanTaskCreateResult result = scanArtifactIngestService.ingest(
                    file, projectId, revision, engine, name, timeoutSeconds,
                    overwrite, skipCallGraph, contentSha256, force,
                    scanMode, baseTaskId, baseRevision,
                    branchName, parentRevision, parentTaskId, changedFiles);
            return buildCreateResponse(result);
        } catch (AppException ex) {
            // 业务异常（如平台上传上限 413）带自己的状态码与统一失败体，不能被下面的兜底压成 500
            throw ex;
        } catch (IllegalArgumentException | IllegalStateException ex) {
            return badRequest(ex.getMessage());
        } catch (Exception ex) {
            return serverError("CI 制品接入失败: " + ex.getMessage());
        }
    }

    private ResponseEntity<?> buildCreateResponse(ScanTaskCreateResult result) {
        AuditTaskDTO task = result.getTask();
        if (!result.isReplayed()) {
            LogUtils.logAudit("SCAN_TASK_CREATE", "taskId=" + task.getId()
                    + " projectId=" + task.getProjectId()
                    + " revision=" + task.getRevision()
                    + " engine=" + task.getEngine());
        }
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("id", task.getId());
        body.put("taskId", task.getId());
        body.put("status", task.getStatus());
        body.put("projectId", task.getProjectId());
        body.put("revision", task.getRevision());
        body.put("engine", task.getEngine());
        body.put("idempotencyKey", task.getIdempotencyKey());
        body.put("replayed", result.isReplayed());
        body.put("reportUrl", "/defect-audit?projectId=" + task.getProjectId());

        HttpStatus status = result.isReplayed() ? HttpStatus.OK : HttpStatus.ACCEPTED;
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(status);
        if (result.isReplayed()) {
            builder.header("X-Task-Replayed", "true");
        }
        return builder.body(body);
    }

    private ResponseEntity<?> badRequest(String message) {
        return ResponseEntity.badRequest()
                .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null));
    }

    private ResponseEntity<?> serverError(String message) {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, message, null));
    }
}
