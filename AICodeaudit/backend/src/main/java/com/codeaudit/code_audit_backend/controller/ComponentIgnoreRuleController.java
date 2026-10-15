package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule;
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 组件忽略名单管理：命中组件的代码跳过 SAST 扫描与 AI 审计（SCA 组件清单/CVE 不受影响）。
 */
@RestController
@RequestMapping("/api/component-ignore-rules")
@RequiredArgsConstructor
public class ComponentIgnoreRuleController {

    private final ComponentIgnoreRuleService componentIgnoreRuleService;

    @GetMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> list() {
        List<ComponentIgnoreRule> rules = componentIgnoreRuleService.findAll();
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("content", rules);
        return ResponseEntity.ok(body);
    }

    @PostMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> create(@RequestBody ComponentIgnoreRule rule) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(componentIgnoreRuleService.create(rule));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, e.getMessage(), null));
        }
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> update(@PathVariable Long id, @RequestBody ComponentIgnoreRule rule) {
        try {
            return ResponseEntity.ok(componentIgnoreRuleService.update(id, rule));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, e.getMessage(), null));
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        }
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> delete(@PathVariable Long id) {
        try {
            componentIgnoreRuleService.delete(id);
            Map<String, Object> body = new HashMap<String, Object>();
            body.put("message", "删除成功");
            return ResponseEntity.ok(body);
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        }
    }

    @PatchMapping("/{id}/toggle")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<?> toggle(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(componentIgnoreRuleService.toggle(id));
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        }
    }
}
