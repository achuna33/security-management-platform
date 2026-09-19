package com.codeaudit.code_audit_backend.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Data;

import java.time.Instant;
import java.util.List;

@Data
@JsonInclude(JsonInclude.Include.ALWAYS)
public class AiConfigOverviewResponseDTO {

    private List<AiConfigOverviewEntryDTO> entries;
    private Instant generatedAt;
}
