package com.codeaudit.code_audit_backend.finding;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Builder
public class FindingMergeResult {
    private int created;
    private int linked;
    private int regressed;
    private int sastCount;
    private int scaCount;
    /** 是否执行了缺席推断（再现流转不受此影响）；只关联/回填恒为 false */
    private boolean absenceInferenceApplied;
    /** 未执行缺席推断的原因：可比性守卫、非正式扫描、自动关闭未启用、没有可比基线 */
    @Builder.Default
    private List<String> guardReasons = new ArrayList<String>();
}
