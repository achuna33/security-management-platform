package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.LoginLogDTO;
import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.LoginResultType;
import com.codeaudit.code_audit_backend.service.LoginLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/login-logs")
@RequiredArgsConstructor
public class LoginLogController {

    private final LoginLogService loginLogService;

    @GetMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:update')")
    public ResponseEntity<Map<String, Object>> list(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String failureReason,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "loginTime") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir) {
        Sort sort = "asc".equalsIgnoreCase(sortDir)
                ? Sort.by(sortBy).ascending()
                : Sort.by(sortBy).descending();
        PageRequest pageable = PageRequest.of(page, size, sort);

        LoginResultType resultType = parseResult(result);
        LoginFailureReason failure = parseFailureReason(failureReason);

        Page<LoginLogDTO> resultPage = loginLogService.search(
                username, resultType, failure, startTime, endTime, pageable);

        Map<String, Object> response = new HashMap<String, Object>();
        response.put("content", resultPage.getContent());
        response.put("totalElements", resultPage.getTotalElements());
        response.put("totalPages", resultPage.getTotalPages());
        response.put("currentPage", resultPage.getNumber());
        response.put("size", resultPage.getSize());
        return ResponseEntity.ok(response);
    }

    private LoginResultType parseResult(String result) {
        if (!StringUtils.hasText(result)) {
            return null;
        }
        try {
            return LoginResultType.valueOf(result.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private LoginFailureReason parseFailureReason(String failureReason) {
        if (!StringUtils.hasText(failureReason)) {
            return null;
        }
        try {
            return LoginFailureReason.valueOf(failureReason.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
