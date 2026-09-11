package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.inspect.LanguageInspectService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 代码审计页交互能力聚合门面（Inspect SPI）。
 * 见 docs/language-analysis-inspect-spi-design.md。
 */
@RestController
@RequestMapping("/api/code-audit/inspect")
@RequiredArgsConstructor
public class CodeAuditInspectController {

    private final LanguageInspectService languageInspectService;

    @GetMapping("/capabilities")
    public ResponseEntity<Map<String, Object>> capabilities(
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String language) {
        return ResponseEntity.ok(languageInspectService.resolve(projectId, language));
    }
}
