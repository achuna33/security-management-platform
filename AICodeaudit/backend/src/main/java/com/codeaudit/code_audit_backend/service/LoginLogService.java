package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.LoginLogDTO;
import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.LoginResultType;
import com.codeaudit.code_audit_backend.model.User;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import javax.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;

public interface LoginLogService {
    void recordSuccess(User user, HttpServletRequest request);

    void recordFailure(String username, LoginFailureReason reason, HttpServletRequest request);

    Page<LoginLogDTO> search(String username,
                             LoginResultType result,
                             LoginFailureReason failureReason,
                             LocalDateTime startTime,
                             LocalDateTime endTime,
                             Pageable pageable);
}
