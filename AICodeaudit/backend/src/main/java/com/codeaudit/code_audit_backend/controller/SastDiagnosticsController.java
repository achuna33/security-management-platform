package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.SastChainDiagnosticsService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/sast")
@RequiredArgsConstructor
@Slf4j
public class SastDiagnosticsController {

    private final SastChainDiagnosticsService diagnosticsService;

    @GetMapping("/chain-diagnostics")
    public ResponseEntity<Map<String, Object>> diagnoseChainBreak(
            @RequestParam int projectId,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String sinkPattern,
            @RequestParam(required = false) Integer callChainLimit,
            @RequestParam(required = false) List<String> changedFile,
            @RequestParam(required = false, defaultValue = "false") boolean taint) {
        try {
            Map<String, Object> diagnostics = diagnosticsService.diagnose(
                    projectId, from, sinkPattern, callChainLimit, changedFile, taint);
            Map<String, Object> response = new HashMap<String, Object>();
            response.put("success", true);
            response.put("diagnostics", diagnostics);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("SAST chain diagnostics failed projectId={} from={} sinkPattern={}: {}",
                    projectId, from, sinkPattern, e.getMessage(), e);
            Map<String, Object> response = new HashMap<String, Object>();
            return ResponseEntity.status(500).body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "SAST 断链诊断失败: " + e.getMessage(), null));
        }
    }
}
