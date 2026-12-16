package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 方案 2：每跳污点源并集（incoming / Web / 跨跳变量名），首跳优先 Web/Request。
 */
public final class V2TaintSourceInitializer {

    private static final Logger log = LoggerFactory.getLogger(V2TaintSourceInitializer.class);

    private V2TaintSourceInitializer() {
    }

    /**
     * 构建本跳初始 {@code pollutionSourceMap}（变量名 → 类型）。
     * 形参类型同步由 {@link com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService} 统一处理。
     *
     * @param chainEntryHop true 表示 Neo4j 链上首个被分析的方法
     */
    public static InitialSourceResult applyInitialSources(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList,
            CodeParser.MethodInfo method,
            String fullCode,
            Set<Integer> incomingTaintedParamIndices,
            CrossHopTaintState crossHopState,
            boolean chainEntryHop) {
        return applyInitialSources(pollutionSourceMap, paramList, method, fullCode,
                incomingTaintedParamIndices, crossHopState, chainEntryHop, null);
    }

    /**
     * TODO-023 收口：frameworkSourceEntries 来自框架模型包（可空），供 SourceClassifier
     * 优先按包 marker 做入口分类；空时分类器回落内置标记（行为不变）。
     */
    public static InitialSourceResult applyInitialSources(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList,
            CodeParser.MethodInfo method,
            String fullCode,
            Set<Integer> incomingTaintedParamIndices,
            CrossHopTaintState crossHopState,
            boolean chainEntryHop,
            List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries) {

        DefaultCodeParser parser = new DefaultCodeParser();
        Map<String, String> webSources = fullCode != null
                ? parser.collectWebInputTaintSources(method, fullCode)
                : java.util.Collections.<String, String>emptyMap();

        if (chainEntryHop) {
            boolean assumed = applyChainEntrySources(
                    pollutionSourceMap, paramList, webSources, method, fullCode,
                    frameworkSourceEntries);
            // 入口层：链首 Source 分类（taxonomy 多档化），随结果透出供可信度基础分使用；
            // 方法域收窄（调研 §10-1）：方法注解/用法标记只对链首方法文本块生效
            SourceClassifier.SourceKind sourceKind = SourceClassifier.classify(
                    webSources, paramList, fullCode, assumed, frameworkSourceEntries,
                    method != null ? method.getMethodBlock() : null);
            // TODO-138：链首 Web 源细档类别（header/cookie/param/body/...），供 finding 级输入源标记
            Set<String> sourceCategories = webSources.isEmpty()
                    ? java.util.Collections.<String>emptySet()
                    : parser.collectWebInputTaintSourceCategories(method, fullCode);
            return new InitialSourceResult(assumed, false, sourceKind, sourceCategories,
                    parser.collectSourceApiEvidence(method, fullCode));
        }
        CrossHopTaintState hop = crossHopState != null ? crossHopState : CrossHopTaintState.empty();
        Set<Integer> effectiveIncoming = buildEffectiveIncomingIndices(incomingTaintedParamIndices, hop);

        Set<Integer> indexBoundParams = new HashSet<Integer>();
        if (effectiveIncoming != null) {
            for (int i = 0; i < paramList.size(); i++) {
                if (effectiveIncoming.contains(i)) {
                    CodeParser.ParameterInfo p = paramList.get(i);
                    pollutionSourceMap.put(p.getName(), p.getType());
                    indexBoundParams.add(Integer.valueOf(i));
                }
            }
        }
        for (Map.Entry<String, String> web : webSources.entrySet()) {
            pollutionSourceMap.put(web.getKey(), web.getValue());
        }
        // 非链首跳也可能带规则源语义（如解压方法在第二跳才出现 getNextEntry）：
        // 源 API 证据逐跳透出，由链轨迹累计——sourceRequired 规则的闸门看全链并集。
        // webSources 为空说明本跳没识别到任何源（含 zip），跳过证据收集省一次 AST 走查。
        Set<String> hopEvidence = webSources.isEmpty()
                ? java.util.Collections.<String>emptySet()
                : parser.collectSourceApiEvidence(method, fullCode);
        for (Map.Entry<Integer, String> binding : hop.getTaintedArgVarNames().entrySet()) {
            int idx = binding.getKey();
            if (idx >= 0 && idx < paramList.size()) {
                CodeParser.ParameterInfo p = paramList.get(idx);
                pollutionSourceMap.put(p.getName(), p.getType());
                indexBoundParams.add(Integer.valueOf(idx));
            }
        }
        // M6 修复：变量名匹配仅作兜底 —— 调用点污染实参名与本跳形参名碰巧相同但位置不对应时，
        // 仍标污（保召回）但标记为弱绑定（降信：incompleteTaintBinding → 不产出权威 PROVEN）
        boolean nameMatchedOnlyBinding = false;
        Set<String> taintedVarNameSet = new HashSet<String>(hop.getTaintedArgVarNames().values());
        // B5：按实参类型做弱绑定校验 —— 名字撞车但类型明显不符（如 String 实参对上 int 形参）时不标污，
        // 减少假绑定；任一侧类型未知则保持原召回行为。
        Map<String, String> argTypeByName = new java.util.HashMap<String, String>();
        for (Map.Entry<Integer, String> nameEntry : hop.getTaintedArgVarNames().entrySet()) {
            String type = hop.getTaintedArgVarTypes().get(nameEntry.getKey());
            if (type != null && !type.isEmpty()) {
                argTypeByName.put(nameEntry.getValue(), type);
            }
        }
        for (int i = 0; i < paramList.size(); i++) {
            CodeParser.ParameterInfo p = paramList.get(i);
            if (!taintedVarNameSet.contains(p.getName())) {
                continue;
            }
            if (!nameTypeCompatible(argTypeByName.get(p.getName()), p.getType())) {
                log.debug("弱绑定类型不符，跳过标污: param={}({}) argType={}",
                        p.getName(), p.getType(), argTypeByName.get(p.getName()));
                continue;
            }
            pollutionSourceMap.put(p.getName(), p.getType());
            if (!indexBoundParams.contains(Integer.valueOf(i))) {
                nameMatchedOnlyBinding = true;
            }
        }
        return new InitialSourceResult(false, nameMatchedOnlyBinding, null,
                java.util.Collections.<String>emptySet(), hopEvidence);
    }

    /**
     * B5：变量名弱绑定的类型兼容性检查 —— 两端类型都已知且简单名不一致时视为不兼容
     * （如 "java.lang.String" vs "int"）；任一端未知（null/""/&lt;unknown&gt;）时放行（保持召回）。
     */
    static boolean nameTypeCompatible(String argType, String paramType) {
        String arg = simpleTypeName(argType);
        String param = simpleTypeName(paramType);
        if (arg == null || param == null) {
            return true;
        }
        return arg.equals(param);
    }

    private static String simpleTypeName(String type) {
        if (type == null) {
            return null;
        }
        String t = type.trim();
        if (t.isEmpty() || "<unknown>".equals(t)) {
            return null;
        }
        t = t.split("<")[0].trim();
        int dot = t.lastIndexOf('.');
        return dot >= 0 ? t.substring(dot + 1) : t;
    }

    /** 初始源装配结果：assumedSource（仅链首有意义）+ 变量名兜底弱绑定标记（M6）+ 链首入口分类。 */
    public static final class InitialSourceResult {
        private final boolean assumedSource;
        private final boolean nameMatchedOnlyBinding;
        private final SourceClassifier.SourceKind sourceKind;
        /** TODO-138：链首 Web 源细档类别（SourceType 名称，非链首跳或无 Web 源为空集）。 */
        private final Set<String> sourceCategories;
        /** 本跳源 API 证据（@RequestParam / getHeader / ZipEntry.getName …），链轨迹累计后供 sourceRequired 闸门。 */
        private final Set<String> sourceApiEvidence;

        InitialSourceResult(boolean assumedSource, boolean nameMatchedOnlyBinding,
                            SourceClassifier.SourceKind sourceKind) {
            this(assumedSource, nameMatchedOnlyBinding, sourceKind,
                    java.util.Collections.<String>emptySet());
        }

        InitialSourceResult(boolean assumedSource, boolean nameMatchedOnlyBinding,
                            SourceClassifier.SourceKind sourceKind, Set<String> sourceCategories) {
            this(assumedSource, nameMatchedOnlyBinding, sourceKind, sourceCategories,
                    java.util.Collections.<String>emptySet());
        }

        InitialSourceResult(boolean assumedSource, boolean nameMatchedOnlyBinding,
                            SourceClassifier.SourceKind sourceKind, Set<String> sourceCategories,
                            Set<String> sourceApiEvidence) {
            this.assumedSource = assumedSource;
            this.nameMatchedOnlyBinding = nameMatchedOnlyBinding;
            this.sourceKind = sourceKind;
            this.sourceCategories = sourceCategories == null
                    ? java.util.Collections.<String>emptySet()
                    : java.util.Collections.unmodifiableSet(
                            new LinkedHashSet<String>(sourceCategories));
            this.sourceApiEvidence = sourceApiEvidence == null
                    ? java.util.Collections.<String>emptySet()
                    : java.util.Collections.unmodifiableSet(
                            new LinkedHashSet<String>(sourceApiEvidence));
        }

        public boolean isAssumedSource() {
            return assumedSource;
        }

        /** true 表示有形参仅因变量名与上一跳污染实参相同而被标污（位置未对应），应降信。 */
        public boolean isNameMatchedOnlyBinding() {
            return nameMatchedOnlyBinding;
        }

        /** 链首入口分类（非链首跳为 null）。 */
        public SourceClassifier.SourceKind getSourceKind() {
            return sourceKind;
        }

        /** TODO-138：链首 Web 源细档类别（不可变，空集表示未识别到 Web 源）。 */
        public Set<String> getSourceCategories() {
            return sourceCategories;
        }

        /** 本跳源 API 证据（不可变，空集表示本跳无识别源）。 */
        public Set<String> getSourceApiEvidence() {
            return sourceApiEvidence;
        }
    }

    private static boolean applyChainEntrySources(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList,
            Map<String, String> webSources,
            CodeParser.MethodInfo method,
            String fullCode,
            List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries) {

        for (Map.Entry<String, String> web : webSources.entrySet()) {
            pollutionSourceMap.put(web.getKey(), web.getValue());
        }
        for (int i = 0; i < paramList.size(); i++) {
            CodeParser.ParameterInfo p = paramList.get(i);
            if (SourceClassifier.isProvenSourceParameterType(p.getType())
                    || webSources.containsKey(p.getName())) {
                pollutionSourceMap.put(p.getName(), p.getType());
            }
        }
        if (!pollutionSourceMap.isEmpty()) {
            return false;
        }
        SourceClassifier.SourceKind kind = SourceClassifier.classify(
                webSources, paramList, fullCode, false, frameworkSourceEntries,
                method != null ? method.getMethodBlock() : null);
        if (SourceClassifier.allowsAllParameterTaint(kind) && !paramList.isEmpty()) {
            String methodLabel = method != null ? method.getName() : "?";
            log.debug("V2 链首识别到非 Web 入口 {}，按入口参数标污且允许权威判定 method={}",
                    kind, methodLabel);
            for (CodeParser.ParameterInfo p : paramList) {
                pollutionSourceMap.put(p.getName(), p.getType());
            }
            return false;
        }
        if (!paramList.isEmpty()) {
            String methodLabel = method != null ? method.getName() : "?";
            log.debug("V2 链首无识别入口，使用 ASSUMED 全参污点，仅允许候选结论 method={}", methodLabel);
            for (CodeParser.ParameterInfo p : paramList) {
                pollutionSourceMap.put(p.getName(), p.getType());
            }
            return true;
        }
        return false;
    }

    /**
     * 合并 incoming 下标与跨跳 varNames 的 key，避免仅传 {0} 时漏掉 userId 等形参。
     */
    static Set<Integer> buildEffectiveIncomingIndices(
            Set<Integer> incomingTaintedParamIndices,
            CrossHopTaintState crossHopState) {
        Set<Integer> merged = new LinkedHashSet<Integer>();
        if (incomingTaintedParamIndices != null) {
            merged.addAll(incomingTaintedParamIndices);
        }
        if (crossHopState != null) {
            merged.addAll(crossHopState.getTaintedParamIndices());
            merged.addAll(crossHopState.getTaintedArgVarNames().keySet());
        }
        return merged.isEmpty() ? null : merged;
    }
}
