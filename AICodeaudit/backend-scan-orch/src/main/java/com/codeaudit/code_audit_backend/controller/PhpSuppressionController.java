package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.php.PhpFindingBaselineService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * PHP SAST 误报基线管理（M4 suppress/baseline）。
 * 用户可忽略误报并保留原因；复扫/报告按基线过滤（引擎侧 PhpFindingBaselineService）。
 */
@RestController
@RequestMapping("/api/php/suppressions")
@RequiredArgsConstructor
public class PhpSuppressionController {

    private final PhpFindingBaselineService baselineService;

    @GetMapping
    public Map<String, Object> list(@RequestParam("projectId") Long projectId) {
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("items", baselineService.listActive(projectId));
        return response;
    }

    @PostMapping
    public Map<String, Object> suppress(@RequestBody Map<String, Object> body) {
        Long projectId = longValue(body.get("projectId"));
        String ruleCode = text(body.get("ruleCode"));
        String file = text(body.get("file"));
        Integer line = intValue(body.get("line"));
        String reason = text(body.get("reason"));
        String operator = text(body.get("suppressedBy"));
        PhpFindingBaselineService.SuppressOutcome outcome =
                baselineService.suppress(projectId, ruleCode, file, line, reason, operator);
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("fingerprint", PhpFindingBaselineService.fingerprintOf(ruleCode, file, line));
        response.put("outcome", outcome.name());
        return response;
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> revoke(@PathVariable("id") Long id) {
        boolean revoked = baselineService.revoke(id);
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("revoked", revoked);
        return response;
    }

    private static Long longValue(Object value) {
        if (value instanceof Number) {
            return Long.valueOf(((Number) value).longValue());
        }
        if (value instanceof String && StringUtils_hasText((String) value)) {
            return Long.valueOf((String) value);
        }
        return null;
    }

    private static Integer intValue(Object value) {
        Long parsed = longValue(value);
        return parsed != null ? Integer.valueOf(parsed.intValue()) : null;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static boolean StringUtils_hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
