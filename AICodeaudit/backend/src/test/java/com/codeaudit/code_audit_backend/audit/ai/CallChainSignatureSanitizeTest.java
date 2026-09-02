package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * 伪 JNI 数组描述符清洗（SAST 帧签名如 {@code Lcom/xq/tmall/service/impl/Byte[];}）。
 */
class CallChainSignatureSanitizeTest {

    @Test
    void repairsMangledJavaLangArrayTypeToCanonicalJni() {
        assertEquals(
                "com.xq.tmall.dao.RewardMapper.select("
                        + "Lcom/xq/tmall/entity/Reward;[Ljava/lang/Byte;"
                        + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;)",
                CallChainSignatureNormalizer.sanitizeJniArrayTypes(
                        "com.xq.tmall.dao.RewardMapper.select("
                                + "Lcom/xq/tmall/entity/Reward;Lcom/xq/tmall/service/impl/Byte[];"
                                + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;)"));
    }

    @Test
    void keepsBusinessPackageForNonJavaLangElementTypes() {
        // 非常见类型按原写入包名视为元素类包名（混淆来自外层类包路径，同包是最好猜测）
        assertEquals(
                "com.example.Foo.bar([Lcom/example/service/Tag;)V",
                CallChainSignatureNormalizer.sanitizeJniArrayTypes(
                        "com.example.Foo.bar(Lcom/example/service/Tag[];)V"));
    }

    @Test
    void handlesMultipleDimensionsAndMultipleParams() {
        assertEquals(
                "a.B.c([[Ljava/lang/String;I)V",
                CallChainSignatureNormalizer.sanitizeJniArrayTypes(
                        "a.B.c(Ljava/lang/String[][];I)V"));
    }

    @Test
    void leavesCanonicalSignaturesUntouched() {
        String canonical = "com.xq.tmall.service.impl.RewardServiceImpl.getList("
                + "Lcom/xq/tmall/entity/Reward;[Ljava/lang/Byte;"
                + "Lcom/xq/tmall/util/OrderUtil;Lcom/xq/tmall/util/PageUtil;)Ljava/util/List;";
        assertSame(canonical, CallChainSignatureNormalizer.sanitizeJniArrayTypes(canonical));
    }

    @Test
    void toleratesMalformedInput() {
        assertNull(CallChainSignatureNormalizer.sanitizeJniArrayTypes(null));
        assertEquals("no-params", CallChainSignatureNormalizer.sanitizeJniArrayTypes("no-params"));
        assertEquals("a.B.c(unclosed",
                CallChainSignatureNormalizer.sanitizeJniArrayTypes("a.B.c(unclosed"));
        // 无包名且非 java.lang 常见类型：保持原样，避免引入更错的签名
        assertEquals("a.B.c(Byte[];)V",
                CallChainSignatureNormalizer.sanitizeJniArrayTypes("a.B.c(Byte[];)V"));
    }
}
