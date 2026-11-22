package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import com.alibaba.fastjson2.JSON;

/** Both dispatchers emit one project-scoped plan and its attributed entries per attempt. */
@Slf4j
public final class AuditTrackDispatch {
    private AuditTrackDispatch() {}

    public static void record(String track, Long projectId, Long planId, Collection<String> entries) {
        if (projectId == null || planId == null) return;
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("timeMs", System.currentTimeMillis());
        event.put("track", track);
        event.put("projectId", projectId);
        event.put("planId", planId);
        event.put("entries", entries.stream().distinct().map(AuditRunContext::digest).collect(Collectors.toList()));
        log.info("AUDIT_TRACK_DISPATCH_V1 {}", JSON.toJSONString(event));
    }
}
