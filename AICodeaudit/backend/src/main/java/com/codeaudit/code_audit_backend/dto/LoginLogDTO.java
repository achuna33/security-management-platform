package com.codeaudit.code_audit_backend.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;

import java.time.LocalDateTime;

@Data
public class LoginLogDTO {
    private Long id;
    private String username;
    private Long userId;
    private String result;
    private String failureReason;
    @JsonProperty("clientIp")
    private String clientIp;
    private String userAgent;
    private LocalDateTime loginTime;
}
