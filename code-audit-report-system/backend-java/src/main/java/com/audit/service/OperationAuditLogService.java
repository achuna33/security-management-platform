package com.audit.service;

import com.audit.model.OperationAuditLog;
import com.audit.model.User;
import com.audit.repository.OperationAuditLogRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.Date;

@Service
public class OperationAuditLogService {
    private static final Logger logger = LoggerFactory.getLogger(OperationAuditLogService.class);

    @Autowired
    private OperationAuditLogRepository repository;

    public void record(String module, String action, String targetType, Object targetId, User operator, String detail) {
        record(module, action, targetType, targetId, operator, null, detail);
    }

    public void record(String module, String action, String targetType, Object targetId,
                       User operator, String fallbackOperatorName, String detail) {
        try {
            OperationAuditLog log = new OperationAuditLog();
            log.setModule(module);
            log.setAction(action);
            log.setTargetType(targetType);
            log.setTargetId(targetId != null ? String.valueOf(targetId) : null);
            log.setOperatorId(operator != null ? operator.getId() : null);
            log.setOperatorName(operator != null ? operator.getUsername() : fallbackOperatorName);
            log.setDetail(detail);
            log.setCreatedAt(new Date());
            repository.save(log);
        } catch (Exception ex) {
            logger.warn("Record operation audit log failed: module={}, action={}, target={}: {}",
                    module, action, targetId, ex.getMessage());
        }
    }
}
