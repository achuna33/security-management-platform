package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SystemOverviewDto;
import com.codeaudit.code_audit_backend.dto.SystemScanHealthDto;
import com.codeaudit.code_audit_backend.dto.BatchSystemDeleteRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckItem;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanResponse;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.service.BatchSystemScanService;
import com.codeaudit.code_audit_backend.service.SystemOverviewService;
import com.codeaudit.code_audit_backend.service.SystemScanHealthService;
import com.codeaudit.code_audit_backend.service.SystemService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/systems")
public class SystemController {

    @Autowired
    private SystemService systemService;

    @Autowired
    private SystemOverviewService systemOverviewService;

    @Autowired
    private SystemScanHealthService systemScanHealthService;

    @Autowired
    private BatchSystemScanService batchSystemScanService;

    /**
     * 获取所有系统
     * @return 系统列表
     */
    @GetMapping
    public ResponseEntity<List<System>> getAllSystems() {
        List<System> systems = systemService.getAllSystems();
        return ResponseEntity.ok(systems);
    }

    /**
     * 下载系统导入模板
     */
    @GetMapping("/import/template")
    public ResponseEntity<byte[]> downloadImportTemplate() {
        try {
            byte[] xlsx = systemService.buildImportTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("系统导入文档.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    /**
     * 批量导入系统
     */
    @PostMapping("/import")
    public ResponseEntity<?> importSystems(@RequestParam("file") MultipartFile file) {
        if (file == null || file.isEmpty()) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "请上传 Excel 文件", null));
        }
        try {
            Map<String, Object> result = systemService.importSystems(file);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "导入失败: " + e.getMessage(), null));
        }
    }

    /**
     * 系统扫描健康度列表：按系统聚合扫描时效与未修复漏洞。
     */
    @GetMapping("/scan-health")
    public ResponseEntity<SystemScanHealthDto> getSystemScanHealth(
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) Long businessLineId,
            @RequestParam(required = false) String owner,
            @RequestParam(required = false) String healthStatus,
            @RequestParam(required = false) Boolean onlyOpenFindings,
            @RequestParam(required = false) Boolean onlyHighRisk,
            @RequestParam(required = false) Boolean onlyRecentFailed,
            @RequestParam(required = false) Boolean onlyNeverScanned,
            @RequestParam(required = false) Integer minDaysSinceLastScan,
            @RequestParam(required = false) Integer scanCycleDays,
            @RequestParam(required = false) String sort,
            @RequestParam(required = false) Integer page,
            @RequestParam(required = false) Integer size) {
        return ResponseEntity.ok(systemScanHealthService.query(
                keyword,
                businessLineId,
                owner,
                healthStatus,
                onlyOpenFindings,
                onlyHighRisk,
                onlyRecentFailed,
                onlyNeverScanned,
                minDaysSinceLastScan,
                scanCycleDays,
                sort,
                page,
                size));
    }

    /**
     * 系统概览（代码审计态势：台账分布、项目版本、扫描记录）
     */
    @GetMapping("/{id}/overview")
    public ResponseEntity<?> getSystemOverview(
            @PathVariable Long id,
            @RequestParam(required = false) Integer year) {
        try {
            SystemOverviewDto overview = systemOverviewService.getOverview(id, year);
            return ResponseEntity.ok(overview);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "加载系统概览失败: " + e.getMessage(), null));
        }
    }

    /**
     * 根据ID获取系统
     * @param id 系统ID
     * @return 系统对象
     */
    @GetMapping("/{id}")
    public ResponseEntity<System> getSystemById(@PathVariable Long id) {
        System system = systemService.getSystemById(id);
        if (system != null) {
            return ResponseEntity.ok(system);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 创建系统
     * @param system 系统对象
     * @return 创建的系统对象
     */
    @PostMapping
    public ResponseEntity<?> createSystem(@RequestBody System system) {
        try {
            System createdSystem = systemService.createSystem(system);
            return ResponseEntity.status(HttpStatus.CREATED).body(createdSystem);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    /**
     * 更新系统
     * @param id 系统ID
     * @param system 系统对象
     * @return 更新后的系统对象
     */
    @PutMapping("/{id}")
    public ResponseEntity<?> updateSystem(@PathVariable Long id, @RequestBody System system) {
        try {
            System updatedSystem = systemService.updateSystem(id, system);
            if (updatedSystem != null) {
                return ResponseEntity.ok(updatedSystem);
            }
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, "系统不存在，ID: " + id, null));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    /**
     * 删除系统
     * @param id 系统ID
     * @return 响应状态
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteSystem(@PathVariable Long id) {
        systemService.deleteSystem(id);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).build();
    }

    /**
     * 批量删除系统：逐系统级联删除项目、漏洞、审计记录等关联数据，单个失败不影响其余系统
     */
    @PostMapping("/batch-delete")
    public ResponseEntity<?> batchDeleteSystems(@RequestBody BatchSystemDeleteRequest request) {
        if (request == null || request.getSystemIds() == null || request.getSystemIds().isEmpty()) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "请至少选择一个要删除的系统", null));
        }
        try {
            return ResponseEntity.ok(systemService.deleteSystems(request.getSystemIds()));
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "批量删除系统失败: " + e.getMessage(), null));
        }
    }

    @PostMapping("/batch-scan")
    public ResponseEntity<?> startBatchScan(@RequestBody BatchSystemScanRequest request) {
        try {
            BatchSystemScanResponse response = batchSystemScanService.createJob(request);
            return ResponseEntity.accepted().body(response);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(ErrorCode.RATE_LIMITED.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.RATE_LIMITED, e.getMessage(), null));
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "批量扫描创建失败: " + e.getMessage(), null));
        }
    }

    /**
     * 批量扫描预检：按与提交时一致的项目版本口径，返回所选系统中将被复用重扫的项目
     * 及其已有扫描数据规模（漏洞数、AI 审计结论数、组件快照数），供前端在提交前
     * 弹出「重复扫描会重置此项目的漏洞信息」确认。
     */
    @PostMapping("/batch-scan/precheck")
    public ResponseEntity<?> precheckBatchScan(@RequestBody BatchSystemScanPrecheckRequest request) {
        if (request == null || request.getSystemIds() == null || request.getSystemIds().isEmpty()) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "请至少选择一个系统", null));
        }
        try {
            List<BatchSystemScanPrecheckItem> items = batchSystemScanService.precheckResetImpact(request);
            return ResponseEntity.ok(items);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "批量扫描预检失败: " + e.getMessage(), null));
        }
    }

    @GetMapping("/batch-scan")
    public ResponseEntity<List<BatchSystemScanResponse>> listBatchScanJobs() {
        return ResponseEntity.ok(batchSystemScanService.listRecentJobs());
    }

    @GetMapping("/batch-scan/{jobId}")
    public ResponseEntity<?> getBatchScanJob(@PathVariable Long jobId) {
        try {
            BatchSystemScanResponse response = batchSystemScanService.getJob(jobId);
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "查询批量扫描状态失败: " + e.getMessage(), null));
        }
    }
}
