package com.codeaudit.code_audit_backend.audit.ai.debrief;

import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.List;

/** 复盘 Agent 输出模型（解析产物）。 */
@Data
@NoArgsConstructor
public class DebriefAnswer {

    private boolean jsonPresent;
    private String summary;
    private List<DebriefPattern> patterns = new ArrayList<DebriefPattern>();
    private List<FalsePositiveSuspect> falsePositiveSuspects = new ArrayList<FalsePositiveSuspect>();

    @Data
    public static class DebriefPattern {
        private String title;
        private String severity;
        private String analysis;
        private String suggestion;
        private List<Long> affectedDefectIds = new ArrayList<Long>();
    }

    @Data
    public static class FalsePositiveSuspect {
        private Long defectId;
        private String reason;
    }
}
