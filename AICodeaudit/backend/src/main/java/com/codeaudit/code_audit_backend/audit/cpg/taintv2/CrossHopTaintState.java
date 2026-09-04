package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Builder;
import lombok.Value;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 跨跳污点上下文：上一跳 Sink 调用处的污染实参下标及变量名。
 */
@Value
@Builder
public class CrossHopTaintState {

    @Builder.Default
    Set<Integer> taintedParamIndices = Collections.emptySet();

    /**
     * 调用点实参下标 → 变量名（如 1 → userId）。
     */
    @Builder.Default
    Map<Integer, String> taintedArgVarNames = Collections.emptyMap();

    /**
     * 调用点实参下标 → 类型（B5：下一跳变量名弱绑定的类型校验；未知为 "&lt;unknown&gt;" 或 null）。
     */
    @Builder.Default
    Map<Integer, String> taintedArgVarTypes = Collections.emptyMap();

    public static CrossHopTaintState empty() {
        return CrossHopTaintState.builder().build();
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames) {
        return fromHopResult(indices, varNames, null);
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames,
            Map<Integer, String> varTypes) {
        Set<Integer> idx = indices != null ? new LinkedHashSet<>(indices) : new LinkedHashSet<Integer>();
        Map<Integer, String> names = varNames != null ? new LinkedHashMap<>(varNames) : new LinkedHashMap<Integer, String>();
        Map<Integer, String> types = varTypes != null ? new LinkedHashMap<>(varTypes) : new LinkedHashMap<Integer, String>();
        return CrossHopTaintState.builder()
                .taintedParamIndices(idx)
                .taintedArgVarNames(names)
                .taintedArgVarTypes(types)
                .build();
    }

    public boolean isEmpty() {
        return taintedParamIndices.isEmpty() && taintedArgVarNames.isEmpty();
    }
}
