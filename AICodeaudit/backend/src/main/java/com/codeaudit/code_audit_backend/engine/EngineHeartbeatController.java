package com.codeaudit.code_audit_backend.engine;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
public class EngineHeartbeatController {

    private final EngineRegistryService registryService;
    private final EngineRegistryProperties properties;

    public EngineHeartbeatController(EngineRegistryService registryService,
                                     EngineRegistryProperties properties) {
        this.registryService = registryService;
        this.properties = properties;
    }

    @PostMapping(EngineHeartbeatPaths.INGEST)
    public ResponseEntity<Map<String, Object>> ingest(HttpServletRequest request) throws IOException {
        if (!properties.isEnabled()) {
            return ResponseEntity.status(ErrorCode.SERVICE_UNAVAILABLE.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.SERVICE_UNAVAILABLE, "engine registry disabled", null));
        }
        byte[] raw = readBody(request);
        JSONObject json;
        try {
            json = JSON.parseObject(new String(raw, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return badRequest("invalid JSON");
        }
        if (json == null) {
            return badRequest("invalid JSON");
        }
        String error = validate(json);
        if (error != null) {
            return badRequest(error);
        }
        EngineHeartbeatPayload payload = toPayload(json);
        if (!properties.isAllowedEngineCode(payload.getEngineCode())) {
            return badRequest("engineCode is not in the whitelist");
        }
        String sourceIp = resolveSourceIp(request);
        String instanceSecret = request.getHeader(EngineHeartbeatPaths.INSTANCE_SECRET_HEADER);
        Map<String, Object> ack;
        try {
            ack = registryService.ingest(payload, sourceIp, instanceSecret);
        } catch (EngineRegistryService.HeartbeatRejectedException e) {
            return ResponseEntity.status(ErrorCode.UNAUTHORIZED.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.UNAUTHORIZED, e.getMessage(), null));
        }
        return ResponseEntity.ok(ack);
    }

    String resolveSourceIp(HttpServletRequest request) {
        if (properties.isTrustedProxy()) {
            String xff = request.getHeader("X-Forwarded-For");
            if (StringUtils.hasText(xff)) {
                String first = xff.split(",")[0].trim();
                if (StringUtils.hasText(first)) {
                    return first;
                }
            }
        }
        return request.getRemoteAddr();
    }

    private String validate(JSONObject json) {
        String engineCode = json.getString("engineCode");
        String instanceKey = json.getString("instanceKey");
        String bootId = json.getString("bootId");
        String hostname = json.getString("hostname");
        if (!StringUtils.hasText(engineCode) || length(engineCode) > 64) {
            return "engineCode is required and must be <= 64 characters";
        }
        if (!StringUtils.hasText(instanceKey) || length(instanceKey) > 128) {
            return "instanceKey is required and must be <= 128 characters";
        }
        if (!StringUtils.hasText(bootId) || length(bootId) > 64) {
            return "bootId is required and must be <= 64 characters";
        }
        if (!StringUtils.hasText(hostname) || length(hostname) > 128) {
            return "hostname is required and must be <= 128 characters";
        }
        Integer port = json.getInteger("port");
        if (port == null || port.intValue() < 1 || port.intValue() > 65535) {
            return "port is required and must be 1-65535";
        }
        if (over(json.getString("engineVersion"), 64)) {
            return "engineVersion must be <= 64 characters";
        }
        if (over(json.getString("contractVersion"), 32)) {
            return "contractVersion must be <= 32 characters";
        }
        if (over(json.getString("advertisedUrl"), 256)) {
            return "advertisedUrl must be <= 256 characters";
        }
        Object meta = json.get("meta");
        if (meta instanceof Map && ((Map<?, ?>) meta).size() > 8) {
            return "meta must have at most 8 keys";
        }
        return null;
    }

    private EngineHeartbeatPayload toPayload(JSONObject json) {
        EngineHeartbeatPayload payload = new EngineHeartbeatPayload();
        payload.setEngineCode(json.getString("engineCode"));
        payload.setInstanceKey(json.getString("instanceKey"));
        payload.setBootId(json.getString("bootId"));
        payload.setHostname(json.getString("hostname"));
        payload.setPort(json.getInteger("port"));
        payload.setEngineVersion(json.getString("engineVersion"));
        payload.setContractVersion(json.getString("contractVersion"));
        payload.setAdvertisedUrl(json.getString("advertisedUrl"));
        payload.setMaxConcurrency(json.getInteger("maxConcurrency"));
        payload.setActiveRuns(json.getInteger("activeRuns"));
        payload.setQueueDepth(json.getInteger("queueDepth"));
        payload.setShuttingDown(Boolean.TRUE.equals(json.getBoolean("shuttingDown")));
        Object meta = json.get("meta");
        if (meta instanceof Map) {
            Map<String, Object> metaMap = new java.util.LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) meta).entrySet()) {
                if (entry.getKey() != null) {
                    metaMap.put(String.valueOf(entry.getKey()), entry.getValue());
                }
            }
            payload.setMeta(metaMap);
        }
        return payload;
    }

    private static byte[] readBody(HttpServletRequest request) throws IOException {
        java.io.InputStream in = request.getInputStream();
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[512];
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        return ResponseEntity.status(400).body(ErrorResponses.toHttpBody(ErrorCode.VALIDATION_FAILED, message, null));
    }

    private static int length(String value) {
        return value == null ? 0 : value.length();
    }

    private static boolean over(String value, int max) {
        return value != null && value.length() > max;
    }
}
