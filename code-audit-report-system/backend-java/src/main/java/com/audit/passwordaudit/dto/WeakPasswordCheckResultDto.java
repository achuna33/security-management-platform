package com.audit.passwordaudit.dto;

import lombok.Data;

@Data
public class WeakPasswordCheckResultDto {
    private Integer rowNo;
    private String account;
    private String inputValue;
    private String inputMasked;
    private String checkMode;
    private String algorithm;
    private String salt;
    private String saltMode;
    private Boolean weak;
    private String matchedPlaintext;
    private String matchedPlaintextMasked;
    private String message;
}
