package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class V2TaintSourceInitializerTest {

    @Test
    void buildEffectiveIncoming_mergesIndicesAndVarNameKeys() {
        CrossHopTaintState state = CrossHopTaintState.builder()
                .taintedParamIndices(new LinkedHashSet<Integer>(Arrays.asList(0)))
                .taintedArgVarNames(new LinkedHashMap<Integer, String>() {{
                    put(0, "token");
                    put(1, "userId");
                }})
                .build();

        Set<Integer> effective = V2TaintSourceInitializer.buildEffectiveIncomingIndices(
                new LinkedHashSet<Integer>(Arrays.asList(0)), state);

        assertEquals(new LinkedHashSet<Integer>(Arrays.asList(0, 1)), effective);
    }

    @Test
    void buildEffectiveIncoming_returnsNullWhenEmpty() {
        assertNull(V2TaintSourceInitializer.buildEffectiveIncomingIndices(null, CrossHopTaintState.empty()));
    }

    @Test
    void taintHopOptions_v2ChainEntry_isChainEntry() {
        TaintHopOptions opts = TaintHopOptions.v2ChainEntry();
        assertTrue(opts.isChainEntryHop());
        assertTrue(opts.safeCrossHopState().isEmpty());
    }

    @Test
    void taintHopOptions_v2EmptyStateFallsBackToChainEntry() {
        TaintHopOptions opts = TaintHopOptions.v2(CrossHopTaintState.empty());
        assertTrue(opts.isChainEntryHop());
    }

    @Test
    void chainEntry_noWeb_marksAllParamFallbackAsAssumed() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo a = param("userInput", "String");
        CodeParser.ParameterInfo b = param("configToken", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("run");

        boolean assumed = V2TaintSourceInitializer.applyInitialSources(
                map,
                Arrays.asList(a, b),
                method,
                "public void run(String userInput, String configToken) { }",
                null,
                CrossHopTaintState.empty(),
                true).isAssumedSource();

        assertTrue(assumed);
        assertTrue(map.containsKey("userInput"));
        assertTrue(map.containsKey("configToken"));
    }

    @Test
    void chainEntry_identifiedMqIsNotAssumed() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo payload = param("payload", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("onMessage");

        V2TaintSourceInitializer.InitialSourceResult result = V2TaintSourceInitializer.applyInitialSources(
                map,
                java.util.Collections.singletonList(payload),
                method,
                "@KafkaListener(topics=\"orders\")\npublic void onMessage(String payload) { }",
                null,
                CrossHopTaintState.empty(),
                true);

        assertFalse(result.isAssumedSource(), "已识别 MQ 入口不得走 ASSUMED 全参回退");
        assertEquals(SourceClassifier.SourceKind.MQ, result.getSourceKind());
        assertTrue(map.containsKey("payload"));
    }

    @Test
    void chainEntry_onlyWebAndRequestParams() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo userId = param("userId", "String");
        CodeParser.ParameterInfo req = param("request", "javax.servlet.http.HttpServletRequest");
        CodeParser.ParameterInfo cfg = param("configToken", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("handle");

        String code =
                "public void handle(String userId, HttpServletRequest request, String configToken) {\n" +
                "  String x = request.getParameter(\"id\");\n" +
                "}\n";

        boolean assumed = V2TaintSourceInitializer.applyInitialSources(
                map,
                Arrays.asList(userId, req, cfg),
                method,
                code,
                null,
                CrossHopTaintState.empty(),
                true).isAssumedSource();

        assertFalse(assumed);
        assertTrue(map.containsKey("request"));
        assertFalse(map.containsKey("configToken"));
        assertFalse(map.containsKey("userId"));
    }

    @Test
    void nonEntryHop_nameOnlyBindingIsFlaggedForDemotion() {
        // M6 修复：形参仅因与上一跳污染实参同名（位置不对应）被标污时，必须标记弱绑定
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo token = param("token", "String");
        CodeParser.ParameterInfo userId = param("userId", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("execute");

        CrossHopTaintState state = CrossHopTaintState.builder()
                .taintedParamIndices(new LinkedHashSet<Integer>(Arrays.asList(0)))
                .taintedArgVarNames(new LinkedHashMap<Integer, String>() {{
                    put(0, "userId");
                }})
                .build();

        V2TaintSourceInitializer.InitialSourceResult result = V2TaintSourceInitializer.applyInitialSources(
                map,
                Arrays.asList(token, userId),
                method,
                "public void execute(String token, String userId) { }",
                state.getTaintedParamIndices(),
                state,
                false);

        assertTrue(map.containsKey("token"), "索引映射仍为准：arg0 → 形参 token");
        assertTrue(map.containsKey("userId"), "变量名兜底仍标污（保召回）");
        assertTrue(result.isNameMatchedOnlyBinding(), "仅变量名命中的绑定必须标记降信");
        assertFalse(result.isAssumedSource());
    }

    @Test
    void nonEntryHop_indexAlignedBindingIsNotFlagged() {
        // 索引映射已覆盖同名形参时，不算弱绑定
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo userId = param("userId", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("find");

        CrossHopTaintState state = CrossHopTaintState.builder()
                .taintedParamIndices(new LinkedHashSet<Integer>(Arrays.asList(0)))
                .taintedArgVarNames(new LinkedHashMap<Integer, String>() {{
                    put(0, "userId");
                }})
                .build();

        V2TaintSourceInitializer.InitialSourceResult result = V2TaintSourceInitializer.applyInitialSources(
                map,
                java.util.Collections.singletonList(userId),
                method,
                "public void find(String userId) { }",
                state.getTaintedParamIndices(),
                state,
                false);

        assertTrue(map.containsKey("userId"));
        assertFalse(result.isNameMatchedOnlyBinding(), "索引与名称一致时不应标记弱绑定");
    }

    private static CodeParser.ParameterInfo param(String name, String type) {
        CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
        p.setName(name);
        p.setType(type);
        return p;
    }
}
