package com.codeaudit.code_audit_backend.dto;

import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.User;
import lombok.Data;

@Data
public class AuthenticationResult {
    private final boolean success;
    private final User user;
    private final LoginFailureReason failureReason;

    public static AuthenticationResult success(User user) {
        return new AuthenticationResult(true, user, null);
    }

    public static AuthenticationResult failure(LoginFailureReason reason) {
        return new AuthenticationResult(false, null, reason);
    }

    private AuthenticationResult(boolean success, User user, LoginFailureReason failureReason) {
        this.success = success;
        this.user = user;
        this.failureReason = failureReason;
    }
}
