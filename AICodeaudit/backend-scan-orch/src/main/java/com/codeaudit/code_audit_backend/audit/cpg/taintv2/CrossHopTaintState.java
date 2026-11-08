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

    /**
     * TODO-209/J1 容器键位投影：实参下标 → 全键位视图（键/位 → 污/净）。
     *
     * <p>语义（设计稿 §2.1/§2.2）：上一跳对容器实参提取 {@code ContainerTaintLedger
     * .extractTaintedProjection} 的线序终态视图（目标变量逃逸豁免）；接收跳绑定形参时
     * 预注入账本切片（净键显式入账 = 判净证据）。⊤ / 未注册 / 空视图 → 该下标无条目
     * （整体保守）。列表位序用纯数字字符串键（与账本 parseIndex 同口径）。
     */
    @Builder.Default
    Map<Integer, Map<String, Boolean>> containerKeyProjections = Collections.emptyMap();

    /**
     * TODO-210/J2（D14）字段槽投影：本类字段名 → 污点（**只含污字段**——召回方向单向加污，
     * 与 J1 容器全键位视图的精度方向相反；receiver 已在写侧丢失（this.f/obj.f 折叠裸名），
     * 消费侧按弱绑定降信）。跳内最后污写胜出、跨跳不回读本地字段污染（D6 单向语义）。
     */
    @Builder.Default
    Map<String, Boolean> fieldTaintProjection = Collections.emptyMap();

    public static CrossHopTaintState empty() {
        return CrossHopTaintState.builder().build();
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames) {
        return fromHopResult(indices, varNames, null);
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames,
            Map<Integer, String> varTypes) {
        return fromHopResult(indices, varNames, varTypes, null);
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames,
            Map<Integer, String> varTypes, Map<Integer, Map<String, Boolean>> containerProjections) {
        return fromHopResult(indices, varNames, varTypes, containerProjections, null);
    }

    public static CrossHopTaintState fromHopResult(Set<Integer> indices, Map<Integer, String> varNames,
            Map<Integer, String> varTypes, Map<Integer, Map<String, Boolean>> containerProjections,
            Map<String, Boolean> fieldProjection) {
        Set<Integer> idx = indices != null ? new LinkedHashSet<>(indices) : new LinkedHashSet<Integer>();
        Map<Integer, String> names = varNames != null ? new LinkedHashMap<>(varNames) : new LinkedHashMap<Integer, String>();
        Map<Integer, String> types = varTypes != null ? new LinkedHashMap<>(varTypes) : new LinkedHashMap<Integer, String>();
        Map<Integer, Map<String, Boolean>> projections = containerProjections != null
                ? new LinkedHashMap<>(containerProjections) : new LinkedHashMap<Integer, Map<String, Boolean>>();
        Map<String, Boolean> fields = fieldProjection != null
                ? new LinkedHashMap<>(fieldProjection) : new LinkedHashMap<String, Boolean>();
        return CrossHopTaintState.builder()
                .taintedParamIndices(idx)
                .taintedArgVarNames(names)
                .taintedArgVarTypes(types)
                .containerKeyProjections(projections)
                .fieldTaintProjection(fields)
                .build();
    }

    public boolean isEmpty() {
        return taintedParamIndices.isEmpty() && taintedArgVarNames.isEmpty()
                && containerKeyProjections.isEmpty() && fieldTaintProjection.isEmpty();
    }
}
