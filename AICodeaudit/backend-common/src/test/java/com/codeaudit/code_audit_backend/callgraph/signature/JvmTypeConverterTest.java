package com.codeaudit.code_audit_backend.callgraph.signature;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 覆盖从 {@code CallChainSignatureUtils} 迁移过来的类型转换行为，
 * 场景取自 {@code CallChainSignatureUtilsTest} 已验证过的用例，
 * 确保 Phase 0 新模块的行为与旧实现完全一致。
 */
class JvmTypeConverterTest {

    private static final String CHAIN_SIG =
            "com.example.vuln.controller.FileUploadController.uploadFileWithSizeCheck"
                    + "(Lorg/springframework/web/multipart/MultipartFile;)Ljava/lang/String;";

    @Test
    void stripReturnDescriptor_removesTrailingReturn() {
        String stripped = JvmTypeConverter.stripReturnDescriptor(CHAIN_SIG);
        assertEquals(
                "com.example.vuln.controller.FileUploadController.uploadFileWithSizeCheck"
                        + "(Lorg/springframework/web/multipart/MultipartFile;)",
                stripped);
    }

    @Test
    void generateFullJvmKey_matchesCallGraphLogicalId() {
        List<String> params = Collections.singletonList("org.springframework.web.multipart.MultipartFile");
        String key = JvmTypeConverter.generateFullJvmKey(
                "com.example.vuln.controller.FileUploadController",
                "uploadFileWithSizeCheck",
                params,
                "java.lang.String");
        assertEquals(CHAIN_SIG, key);
    }

    @Test
    void toMethodDescriptor_producesSameLogicalIdAsGenerateFullJvmKey() {
        List<String> params = Collections.singletonList("org.springframework.web.multipart.MultipartFile");
        MethodDescriptor descriptor = JvmTypeConverter.toMethodDescriptor(
                "com.example.vuln.controller.FileUploadController",
                "uploadFileWithSizeCheck",
                params,
                "java.lang.String");
        assertEquals(CHAIN_SIG, descriptor.toLogicalId());
    }

    @Test
    void parseJvmParameterDescriptors_multipartFile() {
        List<String> types = JvmTypeConverter.parseParameterTypesFromSignature(
                "void m(Lorg/springframework/web/multipart/MultipartFile;)V");
        assertEquals(1, types.size());
        assertEquals("org.springframework.web.multipart.MultipartFile", types.get(0));
    }

    @Test
    void parseParameterTypesFromSignature_keepsGenericMapWithAnnotation() {
        List<String> types = JvmTypeConverter.parseParameterTypesFromSignature(
                "public ResponseEntity<Map<String, Object>> ping(@RequestBody Map<String, String> request)");
        assertEquals(Collections.singletonList("Map<String, String>"), types);
    }

    @Test
    void generateFullJvmKey_erasesGenericMapToJavaUtilMap() {
        String key = JvmTypeConverter.generateFullJvmKey(
                "com.madrabbit.controller.challenge.rce.CmdInjectController",
                "ping",
                Collections.singletonList("Map<String, String>"),
                "org.springframework.http.ResponseEntity<java.util.Map<java.lang.String, java.lang.Object>>");
        assertEquals(
                "com.madrabbit.controller.challenge.rce.CmdInjectController"
                        + ".ping(Ljava/util/Map;)Lorg/springframework/http/ResponseEntity;",
                key);
    }

    @Test
    void qualifyWithPackage_basicBehavior() {
        assertEquals("com.example.svc.MyClass",
                JvmTypeConverter.qualifyWithPackage("MyClass", "com.example.svc"));
        assertEquals("com.example.dto.Request",
                JvmTypeConverter.qualifyWithPackage("Request", "com.example.dto"));
        assertEquals("com.other.pkg.Foo",
                JvmTypeConverter.qualifyWithPackage("com.other.pkg.Foo", "com.example.svc"));
        assertEquals("int", JvmTypeConverter.qualifyWithPackage("int", "com.example.svc"));
        assertEquals("void", JvmTypeConverter.qualifyWithPackage("void", "com.example.svc"));
        assertEquals("MyClass", JvmTypeConverter.qualifyWithPackage("MyClass", null));
    }

    @Test
    void convertTypeToJni_primitiveArrayAndBoxedTypes() {
        assertEquals("[I", JvmTypeConverter.convertTypeToJni("int[]"));
        assertEquals("Z", JvmTypeConverter.convertTypeToJni("boolean"));
        assertEquals("Ljava/lang/Boolean;", JvmTypeConverter.convertTypeToJni("java.lang.Boolean"));
        assertEquals("Ljava/util/List;", JvmTypeConverter.convertTypeToJni("java.util.List<String>"));
    }

    @Test
    void resolveJavaType_commonSimpleNames() {
        assertEquals("java.lang.Boolean", JvmTypeConverter.resolveJavaType("Boolean"));
        assertEquals("java.util.Map", JvmTypeConverter.resolveJavaType("Map"));
        assertEquals("com.example.Foo", JvmTypeConverter.resolveJavaType("com.example.Foo"));
    }

    // ---- Phase 1：完整消费式 JNI 判定的两形边界（修旧启发式 startsWith("L") 的两类误判） ----

    @Test
    void parseParameterTypes_sourceFormSingleLongParamNotMistakenForJni() {
        // 旧启发式：paramsPart.startsWith("L") → "(Long id)" 被按 JNI 解析成空列表
        List<String> types = JvmTypeConverter.parseParameterTypesFromSignature("void f(Long id)");
        assertEquals(Collections.singletonList("Long"), types);
    }

    @Test
    void parseParameterTypes_jniPrimitivePairParsedAsTwoParams() {
        // 旧启发式："(II)" 不以 L 开头、无 '/'、长度>1 → 误走源码分支切成 "II" 一段
        List<String> types = JvmTypeConverter.parseParameterTypesFromSignature("f(II)V");
        assertEquals(Arrays.asList("int", "int"), types);
        assertEquals(Collections.singletonList("boolean"),
                JvmTypeConverter.parseParameterTypesFromSignature("f(Z)V"));
    }

    @Test
    void parseReturnType_sourceFormAnchoredBeforeParams() {
        // 旧实现锚 ')'：泛型参数含空格时把参数表并入返回段截出垃圾；现锚 '('
        assertEquals("void",
                JvmTypeConverter.parseReturnTypeFromSignature("void g(Map<String, Integer> m)"));
        assertEquals("Map<String, Integer>",
                JvmTypeConverter.parseReturnTypeFromSignature("Map<String, Integer> g(int x)"));
        assertEquals("void",
                JvmTypeConverter.parseReturnTypeFromSignature("m(Ljava/lang/String;)V"));
    }
}
