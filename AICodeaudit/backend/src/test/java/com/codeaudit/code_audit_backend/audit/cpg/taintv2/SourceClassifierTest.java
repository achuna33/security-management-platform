package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SourceClassifierTest {

    @Test
    void webSourcesTakePriority() {
        Map<String, String> webSources = new HashMap<String, String>();
        webSources.put("request", "javax.servlet.http.HttpServletRequest");

        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                webSources, Collections.<CodeParser.ParameterInfo>emptyList(), null, false));
    }

    @Test
    void multipartParamIsFileUpload() {
        assertEquals(SourceClassifier.SourceKind.FILE_UPLOAD, SourceClassifier.classify(
                null,
                Collections.singletonList(param("file", "org.springframework.web.multipart.MultipartFile")),
                null, false));
    }

    @Test
    void annotationsDriveRpcMqScheduled() {
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@KafkaListener(topics=\"t\")\npublic void onMessage(String msg) {}", true));
        assertEquals(SourceClassifier.SourceKind.RPC, SourceClassifier.classify(
                null, Collections.singletonList(param("req", "String")),
                "@FeignClient(name=\"s\")\npublic interface S {}", true));
        assertEquals(SourceClassifier.SourceKind.SCHEDULED, SourceClassifier.classify(
                null, Collections.<CodeParser.ParameterInfo>emptyList(),
                "@Scheduled(cron=\"0 0 * * * ?\")\npublic void nightly() {}", true));
    }

    @Test
    void fallbackTiers() {
        // 全参回退
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("input", "String")), null, true));
        // 无参方法完全未知
        assertEquals(SourceClassifier.SourceKind.UNKNOWN, SourceClassifier.classify(
                null, Collections.<CodeParser.ParameterInfo>emptyList(), null, false));
    }

    private static CodeParser.ParameterInfo param(String name, String type) {
        CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
        p.setName(name);
        p.setType(type);
        return p;
    }
}
