package com.codeaudit.code_audit_backend.agent.record;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/** Persists outside the scan transaction; recording failures never fail an audit. */
@Service
@RequiredArgsConstructor
@Slf4j
public class AgentExecutionEventService {
    private final AgentExecutionEventWriter writer;
    private final AgentRecordSanitizer sanitizer;

    public void record(AgentExecutionEventRecord record) {
        if (record == null || !StringUtils.hasText(record.getRunId())
                || record.getProjectId() == null || !StringUtils.hasText(record.getEventType())) {
            return;
        }
        try {
            AgentExecutionEvent event = new AgentExecutionEvent();
            event.setRunId(AgentRecordSanitizer.clip(record.getRunId(), 128));
            event.setProjectId(record.getProjectId());
            event.setTaskId(record.getTaskId());
            event.setDefectId(record.getDefectId());
            event.setEventType(AgentRecordSanitizer.clip(record.getEventType(), 32));
            event.setStatus(AgentRecordSanitizer.clip(record.getStatus(), 32));
            event.setTurn(record.getTurn());
            event.setRole(AgentRecordSanitizer.clip(record.getRole(), 20));
            event.setToolCallId(AgentRecordSanitizer.clip(sanitizer.text(record.getToolCallId()), 128));
            event.setToolName(AgentRecordSanitizer.clip(sanitizer.text(record.getToolName()), 128));
            event.setModel(AgentRecordSanitizer.clip(sanitizer.text(record.getModel()), 255));
            event.setDurationMs(record.getDurationMs());
            AgentRecordSanitizer.Sanitized payload = sanitizer.sanitize(record.getPayload());
            event.setPayloadJson(payload.value.toString());
            event.setTruncated(payload.truncated);
            writer.save(event);
        } catch (Exception failure) {
            // Exception text may contain SQL bound values; only emit the exception type.
            log.warn("Agent execution event could not be stored: {}", failure.getClass().getSimpleName());
        }
    }
}
