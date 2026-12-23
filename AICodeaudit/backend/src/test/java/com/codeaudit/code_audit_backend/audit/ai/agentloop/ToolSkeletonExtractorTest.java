package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 压缩骨架提取器契约（确定性结构锚点，零 LLM）：
 * ① supplement_methods：### 头 / 签名行 / 【】标记保留，正文与（…）省略行不保留；
 * ② 图工具/verify_no_callers：JSON 骨架（调用对/核查结论+命中点），坏 JSON 回落 null；
 * ③ 巡检工具：receiptId 引用必须保留（audit_pass 收据只存在于输出文本）；
 * ④ 双预算：单条消息骨架预算与行帽截断；未知工具/无锚点返回 null。
 */
class ToolSkeletonExtractorTest {

    @Test
    void 补码骨架_签名头行标记保留_正文不保留() {
        String content = "### Frame 1 [entry] com.foo.Bar.handle — Bar.java:30\n"
                + "签名: com.foo.Bar.handle(Ljava/lang/String;)\n"
                + "public void handle(String s) {\n"
                + "    sink(s);\n"
                + "}\n"
                + "### Frame 2 [caller] com.foo.Baz.call — Baz.java:88\n"
                + "签名: com.foo.Baz.call()V\n"
                + "（完整代码见上方『审计代码』，此处从略）\n"
                + "【未在项目代码包中找到: com.qux.Nope.f()】";
        String skeleton = ToolSkeletonExtractor.extract("supplement_methods", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("### Frame 1 [entry] com.foo.Bar.handle"));
        assertTrue(skeleton.contains("签名: com.foo.Bar.handle(Ljava/lang/String;)"));
        assertTrue(skeleton.contains("### Frame 2 [caller] com.foo.Baz.call"));
        assertTrue(skeleton.contains("签名: com.foo.Baz.call()V"));
        assertTrue(skeleton.contains("【未在项目代码包中找到: com.qux.Nope.f()】"));
        assertFalse(skeleton.contains("sink(s);"), "方法体正文不进骨架");
        assertFalse(skeleton.contains("（完整代码见上方"), "省略说明行不进骨架");
    }

    @Test
    void 图工具骨架_调用对与截断标记保留() {
        String content = "{\"nodeKey\":\"com.foo.Bar.handle(Ljava/lang/String;)\",\"direction\":\"CALLERS\","
                + "\"total\":8,\"edges\":["
                + "{\"from\":\"com.foo.Baz.call()V\",\"kind\":\"STATIC\",\"origin\":\"CALLGRAPH\",\"heuristic\":false},"
                + "{\"from\":\"com.foo.Qux.run()V\",\"kind\":\"DYNAMIC\",\"origin\":\"SIBLING\",\"heuristic\":true}"
                + "],\"truncated\":true}";
        String skeleton = ToolSkeletonExtractor.extract("expand_frontier", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("nodeKey=com.foo.Bar.handle(Ljava/lang/String;)"));
        assertTrue(skeleton.contains("total=8"));
        assertTrue(skeleton.contains("truncated=true"));
        assertTrue(skeleton.contains("← com.foo.Baz.call()V kind=STATIC"));
        assertTrue(skeleton.contains("← com.foo.Qux.run()V kind=DYNAMIC"));
        // 错误文案（GRAPH_UNAVAILABLE/BAD_REQUEST 前缀）非 JSON → 回落
        assertNull(ToolSkeletonExtractor.extract("query_callers",
                "GRAPH_UNAVAILABLE: 调用图邻接不可用。",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS));
    }

    @Test
    void 图工具骨架_被调用者方向按to提取并保留方向标记() {
        String content = "{\"nodeKey\":\"com.foo.Bar.handle(Ljava/lang/String;)\",\"direction\":\"CALLEES\","
                + "\"total\":3,\"edges\":["
                + "{\"from\":\"com.foo.Bar.handle(Ljava/lang/String;)\",\"to\":\"com.foo.Dao.save()V\",\"kind\":\"STATIC\",\"origin\":\"CALLGRAPH\",\"heuristic\":false},"
                + "{\"from\":\"com.foo.Bar.handle(Ljava/lang/String;)\",\"to\":\"com.foo.Log.info()V\",\"kind\":\"DYNAMIC\",\"origin\":\"SIBLING\",\"heuristic\":true}"
                + "],\"truncated\":true}";
        String skeleton = ToolSkeletonExtractor.extract("query_callees", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("direction=CALLEES"), "方向进骨架，压缩后模型不把下游当上游");
        assertTrue(skeleton.contains("→ com.foo.Dao.save()V kind=STATIC"));
        assertTrue(skeleton.contains("→ com.foo.Log.info()V kind=DYNAMIC"));
        // 中枢节点自身不当作对端出现
        assertFalse(skeleton.contains("← "), "被调用者方向不出现上游箭头");

        // expand_frontier 带 direction=CALLEES 的结果同样按下游读
        String viaExpand = ToolSkeletonExtractor.extract("expand_frontier", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertTrue(viaExpand.contains("→ com.foo.Dao.save()V"));
    }

    @Test
    void 核查骨架_结论与命中点保留() {
        String content = "{\"method\":\"com.foo.Bar.handle\",\"methodName\":\"handle\","
                + "\"scannedFiles\":120,\"callSites\":2,\"ambiguousMentions\":1,\"zeroHit\":false,"
                + "\"hits\":["
                + "{\"file\":\"src/Baz.java\",\"lineNo\":42,\"line\":\"bar.handle(x);\",\"kind\":\"call\"},"
                + "{\"file\":\"src/Qux.java\",\"lineNo\":7,\"line\":\"// handle\",\"kind\":\"mention\"}"
                + "],\"verdictHint\":\"发现 2 处调用点……\"}";
        String skeleton = ToolSkeletonExtractor.extract("verify_no_callers", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("method=com.foo.Bar.handle"));
        assertTrue(skeleton.contains("callSites=2"));
        assertTrue(skeleton.contains("zeroHit=false"));
        assertTrue(skeleton.contains("hit src/Baz.java:42 kind=call"));
        assertFalse(skeleton.contains("verdictHint"), "冗长结论提示不进骨架（结论字段已保留）");
        assertNull(ToolSkeletonExtractor.extract("verify_no_callers", "BAD_REQUEST: 缺少 method 参数。",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS));
    }

    @Test
    void 巡检骨架_receiptId引用保留_缺失回落() {
        // 多行输出：receiptId 在首行行尾（addReceiptMarker 两种形态）
        String multiLine = "package com.foo; receiptId=read-3\nline2\nline3";
        String skeleton = ToolSkeletonExtractor.extract("read", multiLine,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("read receiptId=read-3"), "收据引用必须保留");
        assertTrue(skeleton.contains("package com.foo;"), "首行简述保留");
        assertFalse(skeleton.contains("line2"), "正文其余行不保留");
        // 单行输出：receiptId 在行末 [receiptId=id]
        String singleLine = "(no matches) [receiptId=grep-5]";
        String grepSkeleton = ToolSkeletonExtractor.extract("grep", singleLine,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(grepSkeleton);
        assertTrue(grepSkeleton.contains("receiptId=grep-5"));
        // 无 receiptId（如审计场景借名输出）→ 无锚点回落
        assertNull(ToolSkeletonExtractor.extract("read", "tttttttttt",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS));
    }

    @Test
    void 双预算_单条消息骨架超限截断() {
        StringBuilder content = new StringBuilder();
        for (int i = 0; i < 30; i++) {
            content.append("### Frame ").append(i).append(" [caller] com.foo.C").append(i)
                    .append(".m").append(i).append(" — C").append(i).append(".java:").append(i).append("\n");
            content.append("签名: com.foo.C").append(i).append(".m").append(i).append("()\n");
        }
        String skeleton = ToolSkeletonExtractor.extract("supplement_methods", content.toString(), 600);
        assertNotNull(skeleton);
        assertTrue(skeleton.length() <= 600 + "…（骨架超预算截断，共 60 处锚点）".length(),
                "超预算必须截断");
        assertTrue(skeleton.contains("骨架超预算截断"), "截断标记明确");
        assertFalse(skeleton.contains("### Frame 29"), "截断后不包含尾部锚点");
    }

    @Test
    void 归档读骨架_文件头锚点保留_源码不进摘要() {
        // TODO-224 常驻挂载工具：read_source_file 首行【path】为锚点
        String content = "【src/main/java/com/foo/Bar.java】\npublic class Bar {\n    void m() {}\n}";
        String skeleton = ToolSkeletonExtractor.extract("read_source_file", content,
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("【src/main/java/com/foo/Bar.java】"));
        assertFalse(skeleton.contains("public class Bar"), "源码正文不进骨架");
        // 非【path】开头（错误文案）→ null 回落
        assertNull(ToolSkeletonExtractor.extract("read_source_file", "未找到: Foo",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS));
    }

    @Test
    void 归档检索骨架_命中行与标记保留_上限6条() {
        StringBuilder content = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            content.append("src/F").append(i).append(".java#L").append(i + 10).append(": eval(expr)\n");
        }
        content.append("…（命中已达 50 条上限截断——可加 path_contains 收窄）\n");
        String skeleton = ToolSkeletonExtractor.extract("grep_source", content.toString(),
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        assertTrue(skeleton.contains("src/F0.java#L10: eval(expr)"));
        assertTrue(skeleton.contains("src/F5.java#L15: eval(expr)"));
        assertFalse(skeleton.contains("src/F6.java#L16"), "命中行上限 6 条");
        assertTrue(skeleton.contains("…（命中已达"), "截断标记保留");
        // 无命中文案 → 命中行缺失但有标记语义 → 保留无命中行
        String noHit = ToolSkeletonExtractor.extract("grep_source", "无命中（pattern=jxpath）",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(noHit);
        assertTrue(noHit.contains("无命中（pattern=jxpath）"));
        // 错误文案无锚点 → null 回落
        assertNull(ToolSkeletonExtractor.extract("grep_source", "正则无效: bad[",
                ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS));
    }

    @Test
    void 未知工具与空输入_返回null回落() {
        assertNull(ToolSkeletonExtractor.extract(null, "content", 600));
        assertNull(ToolSkeletonExtractor.extract("supplement_methods", null, 600));
        assertNull(ToolSkeletonExtractor.extract("supplement_methods", "  ", 600));
        assertNull(ToolSkeletonExtractor.extract("unknown_tool", "whatever", 600));
        // supplement_methods 无锚点正文（纯代码文本）→ null
        assertNull(ToolSkeletonExtractor.extract("supplement_methods",
                "public void foo() {\n  bar();\n}", 600));
        assertEquals(300 + "…".length(), longLineSkeleton().length(), "单行超 300 截断加省略号");
    }

    /** 构造单条超长签名行（验证 SKELETON_LINE_MAX_CHARS 行帽）。 */
    private static String longLineSkeleton() {
        StringBuilder signature = new StringBuilder("签名: ");
        for (int i = 0; i < 400; i++) {
            signature.append('s');
        }
        String skeleton = ToolSkeletonExtractor.extract("supplement_methods",
                signature.toString(), ToolSkeletonExtractor.SKELETON_PER_MESSAGE_MAX_CHARS);
        assertNotNull(skeleton);
        return skeleton;
    }
}
