package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.aimem.AiMemScanStrategyService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/analysis/ai-mem")
@RequiredArgsConstructor
public class AiMemStrategyController {

    private final AiMemScanStrategyService aiMemScanStrategyService;

    @GetMapping("/strategy")
    public ResponseEntity<Map<String, Object>> strategy() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", true);
        body.put("strategy", aiMemScanStrategyService.currentStrategy());
        return ResponseEntity.ok(body);
    }
}
