package com.codeaudit.code_audit_backend.gate.dto;

import lombok.Builder;
import lombok.Value;

import java.time.Instant;
import java.util.List;

@Value
@Builder
public class GateEvaluateResponse {

    boolean passed;
    Long taskId;
    String revision;
    GateSummary summary;
    List<GateBlockingVulnerability> blocking;
    List<GateBlockingComponentVulnerability> componentBlocking;
    String reportUrl;
    Instant evaluatedAt;
}
