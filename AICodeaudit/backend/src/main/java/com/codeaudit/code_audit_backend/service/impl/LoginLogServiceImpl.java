package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.LoginLogDTO;
import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.LoginLogEntity;
import com.codeaudit.code_audit_backend.model.LoginResultType;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.LoginLogRepository;
import com.codeaudit.code_audit_backend.service.LoginLogService;
import com.codeaudit.code_audit_backend.utils.ClientIpUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.persistence.criteria.Predicate;
import javax.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Service
@RequiredArgsConstructor
public class LoginLogServiceImpl implements LoginLogService {

    private final LoginLogRepository loginLogRepository;

    @Override
    @Transactional
    public void recordSuccess(User user, HttpServletRequest request) {
        if (user == null) {
            return;
        }
        LoginLogEntity entity = new LoginLogEntity();
        entity.setUsername(user.getUsername());
        entity.setUserId(user.getId());
        entity.setResult(LoginResultType.SUCCESS);
        entity.setFailureReason(null);
        fillRequestMeta(entity, request);
        loginLogRepository.save(entity);
    }

    @Override
    @Transactional
    public void recordFailure(String username, LoginFailureReason reason, HttpServletRequest request) {
        LoginLogEntity entity = new LoginLogEntity();
        entity.setUsername(username != null && !username.trim().isEmpty() ? username.trim() : "unknown");
        entity.setUserId(null);
        entity.setResult(LoginResultType.FAILURE);
        entity.setFailureReason(reason != null ? reason : LoginFailureReason.UNKNOWN);
        fillRequestMeta(entity, request);
        loginLogRepository.save(entity);
    }

    @Override
    @Transactional(readOnly = true)
    public Page<LoginLogDTO> search(String username,
                                   LoginResultType result,
                                   LoginFailureReason failureReason,
                                   LocalDateTime startTime,
                                   LocalDateTime endTime,
                                   Pageable pageable) {
        Specification<LoginLogEntity> spec = buildSpecification(username, result, failureReason, startTime, endTime);
        return loginLogRepository.findAll(spec, pageable).map(this::toDto);
    }

    private void fillRequestMeta(LoginLogEntity entity, HttpServletRequest request) {
        entity.setClientIp(ClientIpUtils.resolveClientIp(request));
        entity.setUserAgent(ClientIpUtils.getUserAgent(request));
        entity.setLoginTime(LocalDateTime.now());
    }

    private Specification<LoginLogEntity> buildSpecification(String username,
                                                             LoginResultType result,
                                                             LoginFailureReason failureReason,
                                                             LocalDateTime startTime,
                                                             LocalDateTime endTime) {
        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<Predicate>();
            if (StringUtils.hasText(username)) {
                predicates.add(cb.like(root.get("username"), "%" + username.trim() + "%"));
            }
            if (result != null) {
                predicates.add(cb.equal(root.get("result"), result));
            }
            if (failureReason != null) {
                predicates.add(cb.equal(root.get("failureReason"), failureReason));
            }
            if (startTime != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("loginTime"), startTime));
            }
            if (endTime != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("loginTime"), endTime));
            }
            return cb.and(predicates.toArray(new Predicate[predicates.size()]));
        };
    }

    private LoginLogDTO toDto(LoginLogEntity entity) {
        LoginLogDTO dto = new LoginLogDTO();
        dto.setId(entity.getId());
        dto.setUsername(entity.getUsername());
        dto.setUserId(entity.getUserId());
        dto.setResult(entity.getResult() != null ? entity.getResult().name() : null);
        dto.setFailureReason(entity.getFailureReason() != null ? entity.getFailureReason().name() : null);
        dto.setClientIp(entity.getClientIp());
        dto.setUserAgent(entity.getUserAgent());
        dto.setLoginTime(entity.getLoginTime());
        return dto;
    }
}
