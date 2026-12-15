package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import org.slf4j.MDC;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.persistence.criteria.Predicate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Service
@RequiredArgsConstructor
public class AiAuditLogServiceImpl implements AiAuditLogService {

    private final AiAuditLogRepository aiAuditLogRepository;
    private final AiAuditLogWriter aiAuditLogWriter;

    /**
     * 记一条事件。写入是异步的，异步线程上没有登录态：没带操作人的记录在这里（调用线程上）先把操作人取好——
     * 请求线程上是登录用户，批量审计的工作线程上是发起人（{@link LogUtils#runAs}）。
     * 以前留到异步线程上解析，没带操作人的事件一律记成了 anonymous。
     */
    @Override
    public void record(AiAuditLogRecord record) {
        if (record == null || !StringUtils.hasText(record.getEventType())) {
            return;
        }
        String operator = StringUtils.hasText(record.getOperatorUsername())
                ? record.getOperatorUsername()
                : LogUtils.resolveUsername();
        aiAuditLogWriter.write(record, operator, MDC.get("requestId"));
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
}
