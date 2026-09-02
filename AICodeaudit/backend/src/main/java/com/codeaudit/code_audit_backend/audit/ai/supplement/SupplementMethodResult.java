package com.codeaudit.code_audit_backend.audit.ai.supplement;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Builder
public class SupplementMethodResult {
    private boolean ok;
    /** 拼好的「## 按需补充代码」正文；无有效片段时为 null */
    private String supplementText;
    @Builder.Default
    private List<SupplementMethodItem> items = new ArrayList<>();
    private int maxPerRound;
    private int sentThisRound;
    private int totalSent;
    /** 模型未提供任何签名时的提示文案 */
    private String guidance;

    public static SupplementMethodResult guidanceOnly(String guidance) {
        return SupplementMethodResult.builder()
                .ok(true)
                .supplementText(guidance)
                .guidance(guidance)
                .maxPerRound(SupplementMethodService.MAX_METHODS_PER_ROUND)
                .sentThisRound(0)
                .totalSent(0)
                .items(new ArrayList<>())
                .build();
    }
}
