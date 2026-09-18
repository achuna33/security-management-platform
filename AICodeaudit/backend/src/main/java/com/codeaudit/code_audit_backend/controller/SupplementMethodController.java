package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 原 Dify HTTP 补码回调口。已关闭：补码只走进程内 {@code supplement_methods} 工具。
 */
@RestController
@RequestMapping("/api/ai-audit")
public class SupplementMethodController {

    @PostMapping("/supplement-methods")
    public ResponseEntity<Map<String, Object>> supplementMethods(
            @RequestBody(required = false) SupplementMethodsApiRequest body) {
        Map<String, Object> gone = ErrorResponses.toHttpBody(
                ErrorCode.FORBIDDEN, "use in-process tool supplement_methods", null);
        gone.put("ok", false);
        gone.put("message", "HTTP 补码口已关闭，请使用进程内 NativeAgent 补码");
        return ResponseEntity.status(410).body(gone);
    }
}
