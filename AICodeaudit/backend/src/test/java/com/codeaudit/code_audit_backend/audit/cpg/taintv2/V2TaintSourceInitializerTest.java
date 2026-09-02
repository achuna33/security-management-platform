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
                true);

        assertTrue(assumed);
        assertTrue(map.containsKey("userInput"));
        assertTrue(map.containsKey("configToken"));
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
                true);

        assertFalse(assumed);
        assertTrue(map.containsKey("request"));
        assertFalse(map.containsKey("configToken"));
        assertFalse(map.containsKey("userId"));
    }

    private static CodeParser.ParameterInfo param(String name, String type) {
        CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
        p.setName(name);
        p.setType(type);
        return p;
    }
}
