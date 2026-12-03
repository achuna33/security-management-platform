package com.codeaudit.code_audit_backend.service.impl;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.persistence.criteria.Predicate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Slf4j
@Service
@RequiredArgsConstructor
public class AiAuditLogServiceImpl implements AiAuditLogService {

    /** 独立写入 ai.log，与 SAST audit.log 隔离 */
    private static final Logger AI_FILE_LOGGER =
            LoggerFactory.getLogger("com.codeaudit.code_audit_backend.ai.auditlog");

    private static final int MAX_ERROR_MESSAGE = 2000;
    private static final int MAX_DETAIL_JSON = 8000;

    private final AiAuditLogRepository aiAuditLogRepository;

    @Override
    @Async
    public void record(AiAuditLogRecord record) {
        if (record == null || !StringUtils.hasText(record.getEventType())) {
            return;
        }
        try {
            String operator = StringUtils.hasText(record.getOperatorUsername())
                    ? record.getOperatorUsername()
                    : LogUtils.resolveUsername();
            String requestId = MDC.get("requestId");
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

    @Override
    @Transactional(readOnly = true)
    public Page<AiAuditLogDTO> search(String eventType,
                                      String status,
                                      Long projectId,
                                      Long defectId,
                                      Long jobId,
                                      String operatorUsername,
                                      String scene,
                                      LocalDateTime startTime,
                                      LocalDateTime endTime,
                                      Pageable pageable) {
        return search(eventType, status, projectId, defectId, jobId, operatorUsername, scene,
                startTime, endTime, null, pageable);
    }

    @Override
    @Transactional(readOnly = true)
    public Page<AiAuditLogDTO> search(String eventType,
                                      String status,
                                      Long projectId,
                                      Long defectId,
                                      Long jobId,
                                      String operatorUsername,
                                      String scene,
                                      LocalDateTime startTime,
                                      LocalDateTime endTime,
                                      String excludeEventType,
                                      Pageable pageable) {
        Specification<AiAuditLogEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<Predicate>();
            if (StringUtils.hasText(eventType)) {
                predicates.add(cb.equal(root.get("eventType"), eventType.trim()));
            } else if (StringUtils.hasText(excludeEventType)) {
                // 指定了事件类型时以指定为准；未指定时才应用默认排除
                predicates.add(cb.not(cb.equal(root.get("eventType"), excludeEventType.trim())));
            }
            if (StringUtils.hasText(status)) {
                predicates.add(cb.equal(root.get("status"), status.trim()));
            }
            if (projectId != null) {
                predicates.add(cb.equal(root.get("projectId"), projectId));
            }
            if (defectId != null) {
                predicates.add(cb.equal(root.get("defectId"), defectId));
            }
            if (jobId != null) {
                predicates.add(cb.equal(root.get("jobId"), jobId));
            }
            if (StringUtils.hasText(operatorUsername)) {
                predicates.add(cb.like(root.get("operatorUsername"), "%" + operatorUsername.trim() + "%"));
            }
            if (StringUtils.hasText(scene)) {
                predicates.add(cb.like(root.get("scene"), scene.trim() + "%"));
            }
            if (startTime != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("createdAt"), startTime));
            }
            if (endTime != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("createdAt"), endTime));
            }
            return cb.and(predicates.toArray(new Predicate[predicates.size()]));
        };
        return aiAuditLogRepository.findAll(spec, pageable).map(this::toDto);
    }

    @Override
    @Transactional(readOnly = true)
    public AiAuditLogDTO getById(Long id) {
        if (id == null) {
            return null;
        }
        return aiAuditLogRepository.findById(id).map(this::toDto).orElse(null);
    }

    private AiAuditLogDTO toDto(AiAuditLogEntity entity) {
        AiAuditLogDTO dto = new AiAuditLogDTO();
        dto.setId(entity.getId());
        dto.setEventType(entity.getEventType());
        dto.setStatus(entity.getStatus());
        dto.setOperatorUsername(entity.getOperatorUsername());
        dto.setProjectId(entity.getProjectId());
        dto.setSystemId(entity.getSystemId());
        dto.setDefectId(entity.getDefectId());
        dto.setJobId(entity.getJobId());
        dto.setSessionId(entity.getSessionId());
        dto.setScene(entity.getScene());
        dto.setConversationId(entity.getConversationId());
        dto.setDurationMs(entity.getDurationMs());
        dto.setLlmCalls(entity.getLlmCalls());
        dto.setModelName(entity.getModelName());
        dto.setErrorCode(entity.getErrorCode());
        dto.setErrorMessage(entity.getErrorMessage());
        dto.setDetailJson(entity.getDetailJson());
        dto.setRequestId(entity.getRequestId());
        dto.setCreatedAt(entity.getCreatedAt());
        return dto;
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
