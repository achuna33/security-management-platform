package com.audit.passwordaudit.controller;

import com.audit.passwordaudit.dto.PasswordAuditPageDto;
import com.audit.passwordaudit.dto.PasswordAuditResultDto;
import com.audit.passwordaudit.dto.PasswordAuditTaskDto;
import com.audit.passwordaudit.dto.PasswordDictionaryDto;
import com.audit.passwordaudit.dto.WeakPasswordCheckResultDto;
import com.audit.passwordaudit.service.PasswordAuditService;
import com.audit.util.ActionPermissions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

@RestController
@RequestMapping("/api/password-audits")
public class PasswordAuditController {
    private static final Logger logger = LoggerFactory.getLogger(PasswordAuditController.class);

    @Autowired
    private PasswordAuditService passwordAuditService;

    @GetMapping
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<List<PasswordAuditTaskDto>> list(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) Long systemId) {
        return ResponseEntity.ok(passwordAuditService.listTasks(status, projectId, systemId));
    }

    @GetMapping("/algorithms")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<List<String>> algorithms() {
        return ResponseEntity.ok(passwordAuditService.listAlgorithms());
    }

    @GetMapping("/dictionaries")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<List<PasswordDictionaryDto>> dictionaries() {
        return ResponseEntity.ok(passwordAuditService.listDictionaries());
    }

    @PostMapping("/check")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<?> check(
            @RequestParam(defaultValue = "plaintext") String checkMode,
            @RequestParam String value,
            @RequestParam(defaultValue = "md5") String algorithm,
            @RequestParam(required = false) String salt,
            @RequestParam(defaultValue = "prepend") String saltMode,
            @RequestParam(required = false) String keyHex,
            @RequestParam(required = false) String ivHex) {
        try {
            return ResponseEntity.ok(passwordAuditService.checkSingle(
                    checkMode, value, algorithm, salt, saltMode, keyHex, ivHex));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Check weak password failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("弱口令检测失败");
        }
    }

    @PostMapping(value = "/batch-check", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<?> batchCheck(
            @RequestParam(defaultValue = "plaintext") String checkMode,
            @RequestParam(defaultValue = "md5") String algorithm,
            @RequestParam(required = false) String salt,
            @RequestParam(defaultValue = "prepend") String saltMode,
            @RequestParam(required = false) String keyHex,
            @RequestParam(required = false) String ivHex,
            @RequestParam("file") MultipartFile file) {
        try {
            List<WeakPasswordCheckResultDto> results = passwordAuditService.checkBatch(
                    checkMode, file, algorithm, salt, saltMode, keyHex, ivHex);
            return ResponseEntity.ok(results);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Batch check weak password failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("批量弱口令检测失败");
        }
    }

    @GetMapping("/batch-template")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<?> batchTemplate(
            @RequestParam(defaultValue = "plaintext") String checkMode,
            @RequestParam(defaultValue = "md5") String algorithm) {
        try {
            String normalizedMode = checkMode == null ? "plaintext" : checkMode.trim().toLowerCase();
            String normalizedAlgorithm = algorithm == null ? "md5" : algorithm.trim().toLowerCase();
            String filename = "weak-password-" + normalizedMode + "-"
                    + normalizedAlgorithm.replaceAll("[^a-z0-9-]", "-") + "-template.xlsx";
            return excelResponse(
                    passwordAuditService.buildBatchTemplateWorkbook(checkMode, algorithm),
                    filename);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Build password audit batch template failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("生成弱口令批量检测模板失败");
        }
    }

    @PostMapping(value = "/batch-check/export", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize(ActionPermissions.CAN_EXPORT_PASSWORD_AUDITS)
    public ResponseEntity<?> batchCheckExport(
            @RequestParam(defaultValue = "plaintext") String checkMode,
            @RequestParam(defaultValue = "md5") String algorithm,
            @RequestParam(required = false) String salt,
            @RequestParam(defaultValue = "prepend") String saltMode,
            @RequestParam(required = false) String keyHex,
            @RequestParam(required = false) String ivHex,
            @RequestParam("file") MultipartFile file) {
        try {
            byte[] content = passwordAuditService.exportBatchCheckWorkbook(
                    checkMode, file, algorithm, salt, saltMode, keyHex, ivHex);
            return excelResponse(content, "weak-password-batch-result.xlsx");
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Export batch weak password result failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("导出批量弱口令检测结果失败");
        }
    }

    @GetMapping("/{id}")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<?> get(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(passwordAuditService.getTask(id));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(e.getMessage());
        }
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize(ActionPermissions.CAN_CREATE_PASSWORD_AUDITS)
    public ResponseEntity<?> create(
            @RequestParam String taskName,
            @RequestParam(required = false) String mode,
            @RequestParam(defaultValue = "md5") String algorithm,
            @RequestParam(required = false) String salt,
            @RequestParam(defaultValue = "prepend") String saltMode,
            @RequestParam(required = false) String keyHex,
            @RequestParam(required = false) String ivHex,
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) Long systemId,
            @RequestParam(required = false) Long securityAuditTaskId,
            @RequestParam(required = false) Integer workers,
            @RequestParam(required = false) String authorizationNote,
            @RequestParam("targetFile") MultipartFile targetFile,
            @RequestParam(required = false) MultipartFile dictionaryFile) {
        try {
            return ResponseEntity.ok(passwordAuditService.createTask(
                    taskName, mode, algorithm, salt, saltMode, keyHex, ivHex,
                    projectId, systemId, securityAuditTaskId, workers, authorizationNote,
                    targetFile, dictionaryFile));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Create password audit task failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("创建弱口令审计任务失败");
        }
    }

    @GetMapping("/{id}/results")
    @PreAuthorize(ActionPermissions.CAN_VIEW_PASSWORD_AUDITS)
    public ResponseEntity<PasswordAuditPageDto<PasswordAuditResultDto>> results(
            @PathVariable Long id,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ResponseEntity.ok(passwordAuditService.listResults(id, page, size, false));
    }

    @PostMapping("/{id}/cancel")
    @PreAuthorize(ActionPermissions.CAN_CANCEL_PASSWORD_AUDITS)
    public ResponseEntity<?> cancel(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(passwordAuditService.cancelTask(id));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(e.getMessage());
        }
    }

    @GetMapping("/{id}/export")
    @PreAuthorize(ActionPermissions.CAN_EXPORT_PASSWORD_AUDITS)
    public ResponseEntity<?> export(@PathVariable Long id) {
        try {
            Path file = passwordAuditService.exportResults(id);
            byte[] content = Files.readAllBytes(file);
            ByteArrayResource resource = new ByteArrayResource(content);
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            headers.setContentLength(content.length);
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename(file.getFileName().toString(), StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(resource, headers, HttpStatus.OK);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(e.getMessage());
        } catch (Exception e) {
            logger.error("Export password audit result failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("导出弱口令审计结果失败");
        }
    }

    private ResponseEntity<ByteArrayResource> excelResponse(byte[] content, String filename) {
        ByteArrayResource resource = new ByteArrayResource(content);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        headers.setContentLength(content.length);
        headers.setContentDisposition(ContentDisposition.builder("attachment")
                .filename(filename, StandardCharsets.UTF_8)
                .build());
        return new ResponseEntity<>(resource, headers, HttpStatus.OK);
    }
}
