package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 认证策略设置更新请求。
 */
@Data
public class AuthSettingsUpdateDTO {

    /** 新的 Token 有效期（分钟），必填。 */
    private Integer tokenExpirationMinutes;
}
