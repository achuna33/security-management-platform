package com.codeaudit.code_audit_backend.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Data;

import java.time.Instant;
import java.util.Map;

/**
 * Whitelist overview row. Collectors must set these fields explicitly — never copy a source DTO.
 */
@Data
@JsonInclude(JsonInclude.Include.ALWAYS)
public class AiConfigOverviewEntryDTO {

    public static final String READ_OK = "OK";
    public static final String READ_FAILED = "FAILED";
    public static final String SOURCE_READ_FAILED_COPY = "配置源读取失败";

    private String sourceKey;
    private String module;
    private String purpose;
    private String provider;
    private String endpoint;
    private String modelName;
    private Boolean keyConfigured;
    private String keyMasked;
    private Boolean configured;
    private String lastTestResult;
    private Instant lastTestAt;
    private Instant updatedAt;
    private String readStatus;
    private Map<String, Object> extra;
}
