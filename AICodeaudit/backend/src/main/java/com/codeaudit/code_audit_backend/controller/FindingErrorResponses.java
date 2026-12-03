package com.codeaudit.code_audit_backend.controller;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 台账接口出错时的 JSON 响应体（结果体验重做）：{@code { "message": "...", "status": 4xx }}。
 * 此前这些接口只返回状态码、没有响应体，前端拿不到原因；状态码不变（400 / 404 / 409）。
 */
final class FindingErrorResponses {

    private FindingErrorResponses() {
    }

    static ResponseEntity<Map<String, Object>> of(int status, String message) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("message", message != null ? message : "请求失败");
        body.put("status", status);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
