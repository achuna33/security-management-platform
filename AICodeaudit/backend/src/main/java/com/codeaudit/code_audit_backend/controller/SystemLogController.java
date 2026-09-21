package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SystemLogViewDTO;
import com.codeaudit.code_audit_backend.service.ScanOrchLogClient;
import com.codeaudit.code_audit_backend.service.SystemLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

@RestController
@RequestMapping("/api/system/logs")
@RequiredArgsConstructor
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:logs:view')")
public class SystemLogController {

    private static final Set<Integer> ALLOWED_LINES = new HashSet<>(Arrays.asList(100, 500, 1000, 5000));

    private final SystemLogService systemLogService;

    @GetMapping
    public ResponseEntity<SystemLogViewDTO> getLogs(
            @RequestParam String type,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date,
            @RequestParam(defaultValue = "500") int lines) {
        if (!ALLOWED_LINES.contains(lines)) {
            SystemLogViewDTO err = SystemLogViewDTO.error("lines 仅支持: 100、500、1000、5000");
            return ResponseEntity.badRequest().body(err);
        }
        LocalDate d = date != null ? date : LocalDate.now();
        SystemLogViewDTO dto = systemLogService.readTail(type, d, lines);
        if (dto.getMessage() != null) {
            if ("不支持的日志类型".equals(dto.getMessage())) {
                return ResponseEntity.badRequest().body(dto);
            }
            if (dto.getMessage().startsWith(ScanOrchLogClient.UNREACHABLE_PREFIX)) {
                return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(dto);
            }
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(dto);
        }
        return ResponseEntity.ok(dto);
    }
}
