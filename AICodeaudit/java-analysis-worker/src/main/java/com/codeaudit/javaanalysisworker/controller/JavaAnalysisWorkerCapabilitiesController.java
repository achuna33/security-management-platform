package com.codeaudit.javaanalysisworker.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Worker capabilities：声明本进程分析/预览能力，以及结构化 {@code auditDialect}
 *（签名方言/补码围栏；不含 LLM 提示词正文）。
 */
@RestController
@RequestMapping("/worker/v1/capabilities")
public class JavaAnalysisWorkerCapabilitiesController {

    /** 与 JavaDeepAnalyzer.analyzerVersion 及 contracts fixture 对齐。 */
    public static final String ENGINE_VERSION = "java-analysis-worker-0.21.0";

    @GetMapping
    public ResponseEntity<Map<String, Object>> capabilities() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("contractVersion", "worker-v1");
        body.put("engine", "JAVA_DEEP");
        body.put("language", "java");

        Map<String, Object> dialect = new LinkedHashMap<String, Object>();
        dialect.put("language", "java");
        dialect.put("engine", "JAVA_DEEP");
        dialect.put("engineVersion", ENGINE_VERSION);
        dialect.put("signatureDialect", "jni-v1");
        dialect.put("supplementFence", "java");
        dialect.put("logicalIdPrefix", null);
        body.put("auditDialect", dialect);

        List<Map<String, Object>> capabilities = new ArrayList<Map<String, Object>>();
        capabilities.add(capability("analysis.runs", "POST", "/worker/v1/analysis-runs", false));
        capabilities.add(capability("rule.preview", "POST", "/worker/v1/rule-preview", true));
        body.put("capabilities", capabilities);
        return ResponseEntity.ok(body);
    }

    private static Map<String, Object> capability(String id, String method, String path, boolean sync) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("id", id);
        row.put("method", method);
        row.put("path", path);
        row.put("sync", sync);
        return row;
    }
}
