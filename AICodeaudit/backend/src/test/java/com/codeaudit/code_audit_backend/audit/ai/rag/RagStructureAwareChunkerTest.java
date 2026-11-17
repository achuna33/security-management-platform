package com.codeaudit.code_audit_backend.audit.ai.rag;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RagStructureAwareChunkerTest {

    /** 构造一个 Java 方法块（注释填充至约 460 字符），返回行文本列表。 */
    private static List<String> javaMethod(int no) {
        List<String> lines = new ArrayList<String>();
        lines.add("    public void method" + no + "(Long id) {");
        for (int i = 0; i < 6; i++) {
            lines.add("        // padding comment line " + no + "-" + i
                    + " xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        }
        lines.add("        doWork(id);");
        lines.add("    }");
        return lines;
    }

    @Test
    void javaChunkSnapsToMethodBoundary() {
        List<String> lines = new ArrayList<String>();
        lines.add("public class OrderService {");
        int methodTwoEndLine;
        List<String> m1 = javaMethod(1);
        lines.addAll(m1);
        List<String> m2 = javaMethod(2);
        lines.addAll(m2);
        methodTwoEndLine = lines.size();
        List<String> m3 = javaMethod(3);
        lines.addAll(m3);
        lines.add("}");

        List<RagStructureAwareChunker.Piece> pieces =
                RagStructureAwareChunker.chunk(String.join("\n", lines), "java");
        assertTrue(pieces.size() >= 2, "三个方法约 1400 字符应切成多块");
        // 第一块应在方法 2 的收口大括号处断开（方法边界吸附，不从方法中间腰斩）
        assertEquals(methodTwoEndLine, pieces.get(0).endLine);
        assertEquals(methodTwoEndLine + 1, pieces.get(1).startLine);
    }

    @Test
    void singleSmallFileIsOnePieceWithExactLines() {
        String content = "public class A {\n    public void run() {\n        work();\n    }\n}\n";
        List<RagStructureAwareChunker.Piece> pieces = RagStructureAwareChunker.chunk(content, "java");
        assertEquals(1, pieces.size());
        assertEquals(1, pieces.get(0).startLine);
        assertEquals(5, pieces.get(0).endLine);
    }

    @Test
    void oversizedMethodHardCutBounded() {
        StringBuilder giant = new StringBuilder("public class G {\n    public void big() {\n");
        for (int i = 0; i < 80; i++) {
            giant.append("        // filler ").append(i)
                    .append(" aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
        }
        giant.append("    }\n}\n");
        List<RagStructureAwareChunker.Piece> pieces =
                RagStructureAwareChunker.chunk(giant.toString(), "java");
        assertTrue(pieces.size() >= 2, "超长方法应硬切");
        for (RagStructureAwareChunker.Piece piece : pieces) {
            assertTrue(piece.text.length() <= RagStructureAwareChunker.MAX_CHARS + 120,
                    "硬切块不得显著超上限: " + piece.text.length());
        }
    }

    @Test
    void markdownSnapsAtHeadings() {
        String content = "## 一\n" + pad(15) + "\n\n## 二\n" + pad(15) + "\n\n## 三\n" + pad(15) + "\n";
        List<RagStructureAwareChunker.Piece> pieces = RagStructureAwareChunker.chunk(content, "md");
        assertTrue(pieces.size() >= 2);
        // 每块起点应是标题行
        for (RagStructureAwareChunker.Piece piece : pieces) {
            assertTrue(piece.text.startsWith("## "), "markdown 块应以标题开头: " + piece.text.substring(0, 10));
        }
    }

    @Test
    void symbolsExtractedFromSignatures() {
        String text = "public class OrderService {\n"
                + "    public UserProfile getUserById(Long id) {\n"
                + "        return dao.find(id);\n"
                + "    }\n"
                + "    private void validateOrder(Order order) {\n"
                + "        check(order);\n"
                + "    }\n"
                + "}\n";
        List<String> symbols = RagStructureAwareChunker.extractSymbols(text);
        assertTrue(symbols.contains("OrderService"));
        assertTrue(symbols.contains("getUserById"));
        assertTrue(symbols.contains("validateOrder"));
    }

    @Test
    void kindAndLangMapping() {
        assertEquals("code", RagStructureAwareChunker.kindOf("src/main/java/A.java"));
        assertEquals("config", RagStructureAwareChunker.kindOf("config/app.yml"));
        assertEquals("doc", RagStructureAwareChunker.kindOf("docs/readme.md"));
        assertEquals("frontend", RagStructureAwareChunker.kindOf("web/dist/app.js"));
        assertEquals("java", RagStructureAwareChunker.langOf("A.java"));
        assertEquals("yaml", RagStructureAwareChunker.langOf("app.yml"));
    }

    @Test
    void mergedPiecesDoNotStayBelowMinWhenNeighborsExist() {
        // 大量 1 行小节（每节约 100 字符 < MIN 200）→ 相邻合并
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            sb.append("// section ").append(i).append(' ')
                    .append(pad(2)).append('\n');
        }
        List<RagStructureAwareChunker.Piece> pieces = RagStructureAwareChunker.chunk(sb.toString(), "java");
        assertTrue(pieces.size() <= 6, "碎片应被合并: pieces=" + pieces.size());
        assertNotNull(pieces);
        assertFalse(pieces.isEmpty());
    }

    private static String pad(int repeats) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < repeats; i++) {
            sb.append("word aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ");
        }
        return sb.toString();
    }
}
