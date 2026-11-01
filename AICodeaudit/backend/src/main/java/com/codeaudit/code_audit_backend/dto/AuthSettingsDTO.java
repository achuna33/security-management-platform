package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 认证策略设置：当前值 + 出厂默认 + 允许范围（单位均为分钟）。
 */
@Data
public class AuthSettingsDTO {

    /** 当前 Token 有效期。 */
    private Integer tokenExpirationMinutes;

    /** 出厂默认有效期（来自 security.jwt.expiration-ms，重置时回到该值）。 */
    private Integer defaultMinutes;

    /** 允许的最小值。 */
    private Integer minMinutes;

    /** 允许的最大值。 */
    private Integer maxMinutes;
}
