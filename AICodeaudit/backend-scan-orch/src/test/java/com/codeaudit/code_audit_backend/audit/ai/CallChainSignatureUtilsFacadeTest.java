package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallChainSignatureUtilsFacadeTest {

    private static final String CHAIN_SIG =
            "com.example.vuln.controller.FileUploadController.uploadFileWithSizeCheck"
                    + "(Lorg/springframework/web/multipart/MultipartFile;)Ljava/lang/String;";

    @Test
    void stripReturnDescriptor_removesTrailingReturn() {
        String stripped = CallChainSignatureUtils.stripReturnDescriptor(CHAIN_SIG);
        assertEquals(
                "com.example.vuln.controller.FileUploadController.uploadFileWithSizeCheck"
                        + "(Lorg/springframework/web/multipart/MultipartFile;)",
                stripped);
    }

    @Test
    void generateFullJvmKey_matchesCallGraphLogicalId() {
        List<String> params = Collections.singletonList("org.springframework.web.multipart.MultipartFile");
        String key = CallChainSignatureUtils.generateFullJvmKey(
                "com.example.vuln.controller.FileUploadController",
                "uploadFileWithSizeCheck",
                params,
                "java.lang.String");
        assertEquals(CHAIN_SIG, key);
    }

    @Test
    void allLookupKeys_containsChainSignature() {
        List<String> keys = CallChainSignatureUtils.allLookupKeys(CHAIN_SIG);
        assertTrue(keys.contains(CHAIN_SIG));
        assertTrue(keys.contains(CallChainSignatureUtils.stripReturnDescriptor(CHAIN_SIG)));
    }

    @Test
    void indexKeysForMethod_includesFullAndStripped() {
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("uploadFileWithSizeCheck");
        method.setReturnType("java.lang.String");
        CodeParser.ParameterInfo param = new CodeParser.ParameterInfo();
        param.setType("org.springframework.web.multipart.MultipartFile");
        param.setName("file");
        method.setParameters(Collections.singletonList(param));
        method.setMethodBlock("public String uploadFileWithSizeCheck(MultipartFile file) { }");

        List<String> keys = CallChainSignatureUtils.indexKeysForMethod(
                "com.example.vuln.controller.FileUploadController", method);
        assertTrue(keys.contains(CHAIN_SIG));
        assertNotNull(keys.stream().filter(k -> k.contains("uploadFileWithSizeCheck")).findFirst().orElse(null));
    }

    @Test
    void parseJvmParameterDescriptors_multipartFile() {
        List<String> types = CallChainSignatureUtils.parseParameterTypesFromSignature(
                "void m(Lorg/springframework/web/multipart/MultipartFile;)V");
        assertEquals(1, types.size());
        assertEquals("org.springframework.web.multipart.MultipartFile", types.get(0));
    }

    @Test
    void parseParameterTypesFromSignature_keepsGenericMapWithAnnotation() {
        List<String> types = CallChainSignatureUtils.parseParameterTypesFromSignature(
                "public ResponseEntity<Map<String, Object>> ping(@RequestBody Map<String, String> request)");
        assertEquals(Collections.singletonList("Map<String, String>"), types);
    }

    @Test
    void generateFullJvmKey_erasesGenericMapToJavaUtilMap() {
        String key = CallChainSignatureUtils.generateFullJvmKey(
                "com.madrabbit.controller.challenge.rce.CmdInjectController",
                "ping",
                Collections.singletonList("Map<String, String>"),
                "org.springframework.http.ResponseEntity<java.util.Map<java.lang.String, java.lang.Object>>");
        assertEquals(
                "com.madrabbit.controller.challenge.rce.CmdInjectController"
                        + ".ping(Ljava/util/Map;)Lorg/springframework/http/ResponseEntity;",
                key);
    }

    // ---- 同包类型参数场景（核心修复验证）----

    /**
     * 模拟 SAST 工具生成的 logicalId，参数是同包类 SamePackageRequest（FQN），
     * 而 DefaultCodeParser 解析出的 paramType 只有简单名 "SamePackageRequest"（无 import）。
     * 验证：indexKeysForMethod 携带 packageName 后能生成与 logicalId 对齐的 key。
     */
    @Test
    void indexKeysForMethod_withPackageName_coversSamePackageParam() {
        // 调用图 logicalId（来自 SAST）
        String logicalId =
                "com.example.svc.UserService.handleRequest"
                        + "(Lcom/example/svc/SamePackageRequest;)Ljava/lang/String;";

        // DefaultCodeParser 对同包类型只能解析出简单名
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("handleRequest");
        method.setReturnType("String");   // java.lang.String，能被 resolveJavaType 解析
        CodeParser.ParameterInfo param = new CodeParser.ParameterInfo();
        param.setType("SamePackageRequest");   // 同包，无 import，简单名
        param.setName("req");
        method.setParameters(Collections.singletonList(param));
        method.setMethodBlock("public String handleRequest(SamePackageRequest req) { }");

        // 不带 packageName 时，不含 FQN 参数的 key 无法与 logicalId 匹配
        List<String> keysNoPackage = CallChainSignatureUtils.indexKeysForMethod(
                "com.example.svc.UserService", method);
        assertFalseContains(keysNoPackage, logicalId, "no-package mode should NOT produce a FQN key");
        String strippedLogicalId = CallChainSignatureUtils.stripReturnDescriptor(logicalId);
        assertFalseContains(keysNoPackage, strippedLogicalId, "no-package stripped should NOT match either");

        // 带 packageName 时，额外生成同包 FQN 的别名 key，能命中 logicalId 的 strip-return 形式
        List<String> keysWithPackage = CallChainSignatureUtils.indexKeysForMethod(
                "com.example.svc.UserService", method, "com.example.svc");
        assertTrue(keysWithPackage.contains(strippedLogicalId),
                "with packageName, stripped logicalId must be in keys: " + keysWithPackage);
    }

    /**
     * 参数含跨包类型且有 import（FQN 已知）时，不带 packageName 的路径已能匹配，
     * 带 packageName 也不应破坏已有匹配。
     */
    @Test
    void indexKeysForMethod_crossPackageWithImport_alwaysMatches() {
        String logicalId =
                "com.example.controller.FooController.process"
                        + "(Lcom/example/dto/RequestDTO;)V";

        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("process");
        method.setReturnType("void");
        CodeParser.ParameterInfo param = new CodeParser.ParameterInfo();
        param.setType("com.example.dto.RequestDTO");   // import 已解析为 FQN
        param.setName("req");
        method.setParameters(Collections.singletonList(param));
        method.setMethodBlock("public void process(RequestDTO req) { }");

        List<String> keys = CallChainSignatureUtils.indexKeysForMethod(
                "com.example.controller.FooController", method, "com.example.controller");
        String stripped = CallChainSignatureUtils.stripReturnDescriptor(logicalId);
        assertTrue(keys.contains(logicalId) || keys.contains(stripped),
                "cross-package FQN param must produce matching key: " + keys);
    }

    /**
     * qualifyWithPackage：对简单名加包前缀，对 FQN / 基本类型 / void 保持原样。
     */
    @Test
    void qualifyWithPackage_basicBehavior() {
        assertEquals("com.example.svc.MyClass",
                CallChainSignatureUtils.qualifyWithPackage("MyClass", "com.example.svc"));
        assertEquals("com.example.dto.Request",
                CallChainSignatureUtils.qualifyWithPackage("Request", "com.example.dto"));
        // 已有 FQN，不重复加包
        assertEquals("com.other.pkg.Foo",
                CallChainSignatureUtils.qualifyWithPackage("com.other.pkg.Foo", "com.example.svc"));
        // 基本类型不变
        assertEquals("int", CallChainSignatureUtils.qualifyWithPackage("int", "com.example.svc"));
        assertEquals("void", CallChainSignatureUtils.qualifyWithPackage("void", "com.example.svc"));
        // null packageName 原样返回
        assertEquals("MyClass", CallChainSignatureUtils.qualifyWithPackage("MyClass", null));
    }

    /**
     * 多参数场景：参数混合（同包简单名 + java.lang 类型），验证带 packageName 能兜底。
     */
    @Test
    void indexKeysForMethod_mixedParams_withPackageName() {
        // logicalId: (SamePkgClass, String) -> void
        String logicalId =
                "com.example.svc.Svc.doWork"
                        + "(Lcom/example/svc/SamePkgClass;Ljava/lang/String;)V";

        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName("doWork");
        method.setReturnType("void");
        CodeParser.ParameterInfo p1 = new CodeParser.ParameterInfo();
        p1.setType("SamePkgClass");   // 同包，简单名
        p1.setName("obj");
        CodeParser.ParameterInfo p2 = new CodeParser.ParameterInfo();
        p2.setType("java.lang.String");
        p2.setName("name");
        method.setParameters(Arrays.asList(p1, p2));
        method.setMethodBlock("public void doWork(SamePkgClass obj, String name) {}");

        List<String> keys = CallChainSignatureUtils.indexKeysForMethod(
                "com.example.svc.Svc", method, "com.example.svc");
        // void 方法 strip return == full
        assertTrue(keys.contains(logicalId),
                "mixed-param method with packageName must contain full logicalId: " + keys);
    }

    // ---- 辅助方法 ----

    private static void assertFalseContains(List<String> list, String value, String msg) {
        if (list.contains(value)) {
            throw new AssertionError(msg + " — but found: " + value + " in " + list);
        }
    }
}
