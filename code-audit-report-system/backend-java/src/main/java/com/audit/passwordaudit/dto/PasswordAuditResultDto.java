package com.audit.passwordaudit.dto;

import lombok.Data;

import java.util.Date;

@Data
public class PasswordAuditResultDto {
    private Long id;
    private Long taskId;
    private Integer rowNo;
    private String account;
    private String targetValue;
    private String salt;
    private String saltMode;
    private String plaintextMasked;
    private String plaintext;
    private String message;
    private Date createdAt;
}
