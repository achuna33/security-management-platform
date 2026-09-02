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

    private static final Set<String> HTTP_REQUEST_PARAM_TYPES = new HashSet<String>();

    static {
        HTTP_REQUEST_PARAM_TYPES.add("HttpServletRequest");
        HTTP_REQUEST_PARAM_TYPES.add("ServletRequest");
        HTTP_REQUEST_PARAM_TYPES.add("WebRequest");
        HTTP_REQUEST_PARAM_TYPES.add("NativeWebRequest");
        HTTP_REQUEST_PARAM_TYPES.add("javax.servlet.http.HttpServletRequest");
        HTTP_REQUEST_PARAM_TYPES.add("jakarta.servlet.http.HttpServletRequest");
        HTTP_REQUEST_PARAM_TYPES.add("org.springframework.web.context.request.WebRequest");
    }

    private V2TaintSourceInitializer() {
    }

    /**
     * 构建本跳初始 {@code pollutionSourceMap}（变量名 → 类型）。
     * 形参类型同步由 {@link com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService} 统一处理。
     *
     * @param chainEntryHop true 表示 Neo4j 链上首个被分析的方法
     */
    public static boolean applyInitialSources(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList,
            CodeParser.MethodInfo method,
            String fullCode,
            Set<Integer> incomingTaintedParamIndices,
            CrossHopTaintState crossHopState,
            boolean chainEntryHop) {

        DefaultCodeParser parser = new DefaultCodeParser();
        Map<String, String> webSources = fullCode != null
                ? parser.collectWebInputTaintSources(method, fullCode)
                : java.util.Collections.<String, String>emptyMap();

        if (chainEntryHop) {
            return applyChainEntrySources(pollutionSourceMap, paramList, webSources, method);
        } else {
            CrossHopTaintState hop = crossHopState != null ? crossHopState : CrossHopTaintState.empty();
            Set<Integer> effectiveIncoming = buildEffectiveIncomingIndices(incomingTaintedParamIndices, hop);

            if (effectiveIncoming != null) {
                for (int i = 0; i < paramList.size(); i++) {
                    if (effectiveIncoming.contains(i)) {
                        CodeParser.ParameterInfo p = paramList.get(i);
                        pollutionSourceMap.put(p.getName(), p.getType());
                    }
                }
            }
            for (Map.Entry<String, String> web : webSources.entrySet()) {
                pollutionSourceMap.put(web.getKey(), web.getValue());
            }
            for (Map.Entry<Integer, String> binding : hop.getTaintedArgVarNames().entrySet()) {
                int idx = binding.getKey();
                if (idx >= 0 && idx < paramList.size()) {
                    CodeParser.ParameterInfo p = paramList.get(idx);
                    pollutionSourceMap.put(p.getName(), p.getType());
                }
            }
            Set<String> taintedVarNameSet = new HashSet<String>(hop.getTaintedArgVarNames().values());
            for (int i = 0; i < paramList.size(); i++) {
                CodeParser.ParameterInfo p = paramList.get(i);
                if (taintedVarNameSet.contains(p.getName())) {
                    pollutionSourceMap.put(p.getName(), p.getType());
                }
            }
            return false;
        }
    }

    private static boolean applyChainEntrySources(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList,
            Map<String, String> webSources,
            CodeParser.MethodInfo method) {

        for (Map.Entry<String, String> web : webSources.entrySet()) {
            pollutionSourceMap.put(web.getKey(), web.getValue());
        }
        for (int i = 0; i < paramList.size(); i++) {
            CodeParser.ParameterInfo p = paramList.get(i);
            if (isHttpRequestParameterType(p.getType()) || webSources.containsKey(p.getName())) {
                pollutionSourceMap.put(p.getName(), p.getType());
            }
        }
        if (pollutionSourceMap.isEmpty() && !paramList.isEmpty()) {
            String methodLabel = method != null ? method.getName() : "?";
            log.debug("V2 链首无 Web/Request 源，使用 ASSUMED 全参污点，仅允许候选结论 method={}", methodLabel);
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

    private static boolean isHttpRequestParameterType(String type) {
        if (type == null || type.isEmpty()) {
            return false;
        }
        String base = type.split("<")[0].trim();
        if (HTTP_REQUEST_PARAM_TYPES.contains(base)) {
            return true;
        }
        for (String known : HTTP_REQUEST_PARAM_TYPES) {
            if (base.endsWith("." + known) || base.equals(known)) {
                return true;
            }
        }
        return false;
    }
}
