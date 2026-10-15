package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-139：同名重载消歧——链节点 key（JVM 逻辑签名）与方法块签名匹配。
 * 场景：混淆类 a(List)/a(JSONObject) 同名重载，旧「类.方法(」前缀口径
 * 恒命中第一个块（定位错方法体）；全签名（参数描述符）精确命中优先。
 */
class AuditChainViewControllerOverloadMatchTest {

    private static final String CLASS_FQN =
            "org.jeecg.modules.jmreport.desreport.util.JmReportUtil";

    private static CodeStoreMethodBlock block(String signature, int startLine) {
        CodeStoreMethodBlock mb = new CodeStoreMethodBlock();
        mb.setSignature(signature);
        mb.setStartLine(startLine);
        mb.setEndLine(startLine + 8);
        return mb;
    }

    /** 内容库真实形态：canonical（含返回）+ variant（不含返回）成对，文件序插入。 */
    private static List<CodeStoreMethodBlock> jmReportOverloads() {
        return new ArrayList<>(Arrays.asList(
                block(CLASS_FQN + ".a(Ljava/util/List;)Ljava/lang/String;", 145),
                block(CLASS_FQN + ".a(Ljava/util/List;)", 145),
                block(CLASS_FQN + ".a(Lcom/alibaba/fastjson/JSONObject;)Ljava/lang/String;", 149),
                block(CLASS_FQN + ".a(Lcom/alibaba/fastjson/JSONObject;)", 149)));
    }

    @Test
    void fullSignatureKeyHitsOwnOverloadNotFirstOne() {
        CodeStoreMethodBlock matched = AuditChainViewController.matchNodeMethodBlock(
                jmReportOverloads(),
                CLASS_FQN + ".a(Lcom/alibaba/fastjson/JSONObject;)Ljava/lang/String;");
        assertEquals(Integer.valueOf(149), matched.getStartLine(),
                "同名重载按参数描述符命中 a(JSONObject)，而非文件序首个 a(List)");
    }

    @Test
    void keyWithoutReturnStillHitsOwnOverload() {
        CodeStoreMethodBlock matched = AuditChainViewController.matchNodeMethodBlock(
                jmReportOverloads(),
                CLASS_FQN + ".a(Lcom/alibaba/fastjson/JSONObject;)");
        assertEquals(Integer.valueOf(149), matched.getStartLine(),
                "调用图节点 key 不带返回类型时应命中 variant 行（allLookupKeys 变体对齐）");
    }

    @Test
    void listOverloadStillResolvable() {
        CodeStoreMethodBlock matched = AuditChainViewController.matchNodeMethodBlock(
                jmReportOverloads(),
                CLASS_FQN + ".a(Ljava/util/List;)Ljava/lang/String;");
        assertEquals(Integer.valueOf(145), matched.getStartLine());
    }

    @Test
    void unmatchedParamDescriptorFallsBackToFirstPrefixHit() {
        // 参数描述符对不上（图与源码解析形态差异）：退回旧前缀口径（首个命中），行为不劣化
        CodeStoreMethodBlock matched = AuditChainViewController.matchNodeMethodBlock(
                jmReportOverloads(),
                CLASS_FQN + ".a(Lfoo/Unknown;)Ljava/lang/String;");
        assertEquals(Integer.valueOf(145), matched.getStartLine());
    }

    @Test
    void differentMethodNameReturnsNull() {
        assertNull(AuditChainViewController.matchNodeMethodBlock(
                jmReportOverloads(), CLASS_FQN + ".b(Ljava/util/List;)V"));
    }

    @Test
    void nullAndMalformedKeysReturnNull() {
        assertNull(AuditChainViewController.matchNodeMethodBlock(jmReportOverloads(), null));
        assertNull(AuditChainViewController.matchNodeMethodBlock(jmReportOverloads(), "no-paren-key"));
        assertNull(AuditChainViewController.matchNodeMethodBlock(null, CLASS_FQN + ".a()V"));
    }

    @Test
    void multiParamOverloadDisambiguatedByDescriptor() {
        List<CodeStoreMethodBlock> blocks = Arrays.asList(
                block(CLASS_FQN + ".a(Ljava/lang/String;I)V", 200),
                block(CLASS_FQN + ".a(Ljava/lang/String;Ljava/lang/String;)V", 210));
        CodeStoreMethodBlock matched = AuditChainViewController.matchNodeMethodBlock(
                blocks, CLASS_FQN + ".a(Ljava/lang/String;Ljava/lang/String;)V");
        assertEquals(Integer.valueOf(210), matched.getStartLine(),
                "同参数个数不同类型：(String,int) vs (String,String) 按描述符区分");
        assertTrue(matched.getSignature().contains("Ljava/lang/String;Ljava/lang/String;"));
    }
}
