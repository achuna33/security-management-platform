package com.codeaudit.code_audit_backend.gate.dto;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class GateSummary {

    int critical;
    int high;
    int medium;
    int low;
    int blocking;
    Integer componentCritical;
    Integer componentHigh;
    Integer componentMedium;
    Integer componentLow;
    Integer componentBlocking;
}
