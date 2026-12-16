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

    @Test
    void chainEntry_packOnlyMarkerIsNotAssumed() {
        com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry packOnly =
                new com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry();
        packOnly.setKind("source");
        packOnly.setSourceKind("MQ");
        packOnly.setMarkers(java.util.Collections.singletonList("@ServiceActivator"));

        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo payload = param("payload", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("onMessage");

        V2TaintSourceInitializer.InitialSourceResult withoutPack =
                V2TaintSourceInitializer.applyInitialSources(
                        new LinkedHashMap<String, String>(),
                        java.util.Collections.singletonList(payload),
                        method,
                        "@ServiceActivator(inputChannel=\"ch\")\npublic void onMessage(String payload) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true);
        assertTrue(withoutPack.isAssumedSource(), "无包时仅 @ServiceActivator 必须 ASSUMED");

        V2TaintSourceInitializer.InitialSourceResult withPack =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.singletonList(payload),
                        method,
                        "@ServiceActivator(inputChannel=\"ch\")\npublic void onMessage(String payload) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true,
                        java.util.Collections.singletonList(packOnly));
        assertFalse(withPack.isAssumedSource(), "仅包内标记的入口不得走 ASSUMED");
        assertEquals(SourceClassifier.SourceKind.MQ, withPack.getSourceKind());
        assertTrue(map.containsKey("payload"));
    }

    @Test
    void chainEntry_jpaPostLoadPackIsNotAssumed() {
        com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry jpa =
                new com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry();
        jpa.setKind("source");
        jpa.setSourceKind("WEB_REQUEST");
        jpa.setMarkers(java.util.Collections.singletonList("@PostLoad"));
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo entity = param("entity", "User");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("hydrate");
        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.singletonList(entity),
                        method,
                        "@PostLoad void hydrate(User entity) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true,
                        java.util.Collections.singletonList(jpa));
        assertTrue(result.isAssumedSource(),
                "annotation-only @PostLoad without a request-typed param stays ASSUMED");
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, result.getSourceKind());
    }

    @Test
    void chainEntry_authenticationDoesNotTaintSiblingString() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo user = param("user",
                "org.springframework.security.core.Authentication");
        CodeParser.ParameterInfo extra = param("command", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("run");
        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Arrays.asList(user, extra),
                        method,
                        "void run(Authentication user, String command) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true);
        assertFalse(result.isAssumedSource());
        assertTrue(map.containsKey("user"));
        assertFalse(map.containsKey("command"), "sibling String must not be a proven source");
    }

    @Test
    void chainEntry_postLoadAnnotationDoesNotProveSiblingString() {
        com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry jpa =
                new com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry();
        jpa.setKind("source");
        jpa.setSourceKind("WEB_REQUEST");
        jpa.setMarkers(java.util.Collections.singletonList("@PostLoad"));
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo entity = param("entity", "User");
        CodeParser.ParameterInfo extra = param("command", "String");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("hydrate");
        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Arrays.asList(entity, extra),
                        method,
                        "@PostLoad void hydrate(User entity, String command) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true,
                        java.util.Collections.singletonList(jpa));
        assertTrue(result.isAssumedSource(), "annotation-only WEB_REQUEST must stay ASSUMED");
        assertTrue(map.containsKey("command"));
    }

    @Test
    void chainEntry_securityAuthenticationIsNotAssumed() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo user = param("user",
                "org.springframework.security.core.Authentication");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("current");
        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.singletonList(user),
                        method,
                        "void current(Authentication user) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true);
        assertFalse(result.isAssumedSource());
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, result.getSourceKind());
    }

    @Test
    void chainEntry_webFluxExchangeIsNotAssumed() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo exchange = param("exchange",
                "org.springframework.web.server.ServerWebExchange");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("handle");

        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.singletonList(exchange),
                        method,
                        "public void handle(ServerWebExchange exchange) { }",
                        null,
                        CrossHopTaintState.empty(),
                        true);
        assertFalse(result.isAssumedSource(), "WebFlux ServerWebExchange 入口不得 ASSUMED");
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, result.getSourceKind());
        assertTrue(map.containsKey("exchange"));
    }

    /**
     * 源 API 证据（sourceRequired 闸门用）：逐跳透出——zip 源经常出现在非链首跳
     * （解压方法在第二跳），非链首跳的 webSources 合并同样要带证据。
     */
    @Test
    void nonEntryHop_zipReadCarriesSourceApiEvidence() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.ParameterInfo in = param("in", "java.io.InputStream");
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("unzip");
        // findMatchingMethod 按名字 + 形参数匹配：MethodInfo 必须带上形参
        method.setParameters(java.util.Collections.singletonList(in));
        String code = "import java.util.zip.ZipEntry;\n"
                + "import java.util.zip.ZipInputStream;\n"
                + "public class S {\n"
                + "  public void unzip(java.io.InputStream in) throws Exception {\n"
                + "    ZipInputStream zis = new ZipInputStream(in);\n"
                + "    ZipEntry e;\n"
                + "    while ((e = zis.getNextEntry()) != null) {\n"
                + "      write(e.getName());\n"
                + "    }\n"
                + "  }\n"
                + "}";

        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.singletonList(in),
                        method,
                        code,
                        new LinkedHashSet<Integer>(Arrays.asList(0)),
                        CrossHopTaintState.builder().taintedParamIndices(new LinkedHashSet<Integer>(Arrays.asList(0))).build(),
                        false);

        assertTrue(result.getSourceApiEvidence().contains("ZipInputStream.getNextEntry"),
                result.getSourceApiEvidence().toString());
        assertTrue(result.getSourceApiEvidence().contains("ZipEntry.getName"),
                result.getSourceApiEvidence().toString());
        // 非链首跳不重复给入口分类
        assertNull(result.getSourceKind());
    }

    @Test
    void entryHop_webReadCarriesSourceApiEvidence() {
        Map<String, String> map = new LinkedHashMap<String, String>();
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("handler");
        method.setParameters(java.util.Collections.singletonList(
                param("request", "javax.servlet.http.HttpServletRequest")));
        String code = "public class S {\n"
                + "  public String handler(javax.servlet.http.HttpServletRequest request) {\n"
                + "    return request.getHeader(\"X-A\");\n"
                + "  }\n"
                + "}";

        V2TaintSourceInitializer.InitialSourceResult result =
                V2TaintSourceInitializer.applyInitialSources(
                        map,
                        java.util.Collections.<CodeParser.ParameterInfo>emptyList(),
                        method,
                        code,
                        null,
                        CrossHopTaintState.builder().taintedParamIndices(new LinkedHashSet<Integer>(Arrays.asList(0))).build(),
                        true);

        assertTrue(result.getSourceApiEvidence().contains("getHeader"),
                result.getSourceApiEvidence().toString());
        assertTrue(result.getSourceApiEvidence().contains("HttpServletRequest.getHeader"),
                result.getSourceApiEvidence().toString());
    }

    private static CodeParser.ParameterInfo param(String name, String type) {
        CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
        p.setName(name);
        p.setType(type);
        return p;
    }
}
