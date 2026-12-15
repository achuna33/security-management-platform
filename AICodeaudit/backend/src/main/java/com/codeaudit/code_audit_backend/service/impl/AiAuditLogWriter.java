package com.codeaudit.code_audit_backend.service.impl;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

/**
 * AI 审计事件的异步写入（文件 + 库）。单独成一个 bean：{@code @Async} 只在经代理调用时生效，
 * 而操作人、requestId 必须在调用线程上取——异步线程上没有登录态，也没有调用线程的 MDC——
 * 所以由 {@link AiAuditLogServiceImpl#record} 取好后交到这里。写失败只记告警，不影响调用方。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AiAuditLogWriter {

    /** 独立写入 ai.log，与 SAST audit.log 隔离 */
    private static final Logger AI_FILE_LOGGER =
            LoggerFactory.getLogger("com.codeaudit.code_audit_backend.ai.auditlog");
    private static final int MAX_ERROR_MESSAGE = 2000;
    private static final int MAX_DETAIL_JSON = 8000;

    private final AiAuditLogRepository aiAuditLogRepository;

    /**
     * @param operator   调用线程上解析好的操作人
     * @param requestId  调用线程 MDC 里的 requestId（可为 null）
     */
    @Async
    public void write(AiAuditLogRecord record, String operator, String requestId) {
        try {
            String detailJson = null;
            if (record.getDetails() != null && !record.getDetails().isEmpty()) {
                detailJson = truncate(JSON.toJSONString(record.getDetails()), MAX_DETAIL_JSON);
            }
            String errorMessage = truncate(record.getErrorMessage(), MAX_ERROR_MESSAGE);

            writeFileLog(record, operator, requestId, detailJson, errorMessage);
            persistDb(record, operator, requestId, detailJson, errorMessage);
        } catch (Exception e) {
            log.warn("写入 AI 审计日志失败 event={}: {}",
                    record.getEventType(), e.getMessage());
        }
    }

    private void writeFileLog(AiAuditLogRecord record, String operator, String requestId,
                              String detailJson, String errorMessage) {
        AI_FILE_LOGGER.info(
                "[AI_AUDIT] event={} status={} operator={} projectId={} systemId={} defectId={} jobId={} "
                        + "sessionId={} scene={} conversationId={} durationMs={} llmCalls={} model={} "
                        + "errorCode={} errorMessage={} requestId={} details={}",
                nullToDash(record.getEventType()),
                nullToDash(record.getStatus()),
                nullToDash(operator),
                nullToDash(record.getProjectId()),
                nullToDash(record.getSystemId()),
                nullToDash(record.getDefectId()),
                nullToDash(record.getJobId()),
                nullToDash(record.getSessionId()),
                nullToDash(record.getScene()),
                nullToDash(record.getConversationId()),
                nullToDash(record.getDurationMs()),
                nullToDash(record.getLlmCalls()),
                nullToDash(record.getModelName()),
                nullToDash(record.getErrorCode()),
                nullToDash(errorMessage),
                nullToDash(requestId),
                nullToDash(detailJson)
        );
    }

    private void persistDb(AiAuditLogRecord record, String operator, String requestId,
                           String detailJson, String errorMessage) {
        AiAuditLogEntity entity = new AiAuditLogEntity();
        entity.setEventType(record.getEventType().trim());
        entity.setStatus(StringUtils.hasText(record.getStatus()) ? record.getStatus().trim() : "unknown");
        entity.setOperatorUsername(operator);
        entity.setProjectId(record.getProjectId());
        entity.setSystemId(record.getSystemId());
        entity.setDefectId(record.getDefectId());
        entity.setJobId(record.getJobId());
        entity.setSessionId(truncate(record.getSessionId(), 64));
        entity.setScene(truncate(record.getScene(), 96));
        entity.setConversationId(truncate(record.getConversationId(), 255));
        entity.setDurationMs(record.getDurationMs());
        entity.setLlmCalls(record.getLlmCalls());
        entity.setModelName(truncate(record.getModelName(), 128));
        entity.setErrorCode(truncate(record.getErrorCode(), 64));
        entity.setErrorMessage(errorMessage);
        entity.setDetailJson(detailJson);
        entity.setRequestId(truncate(requestId, 64));
        entity.setCreatedAt(LocalDateTime.now());
        aiAuditLogRepository.save(entity);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.length() <= max) {
            return trimmed;
        }
        return trimmed.substring(0, max) + "...(truncated)";
    }

    private static Object nullToDash(Object value) {
        return value == null ? "-" : value;
    }
}
