package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.utils.JvmMethodIds;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 双描述符体系<b>分歧台账</b>（单一 id 构造路径迁移的冻结锚点）。
 *
 * <p>同一份源码声明，同时经 preScanAllDeclarations 登记进声明索引
 * （toJvmType 空间）并经 analyzeFile 产出 AST 节点 id（toJvmDesc 空间），
 * 本测试逐 case 冻结两空间现状输出与 toAstMethodId 归一防线的实际覆盖范围。</p>
 *
 * <p><b>迁移第 3 步（编码器委托 + 字节码去尾）后的台账状态</b>：
 * <ul>
 *   <li><b>已收敛（直接相等）</b>：byte[]/byte[][]/varargs/泛型/同文件内部类——
 *       第 2 步编码器方言统一后索引源码登记值与 AST 节点 id 逐字符相等；</li>
 *   <li><b>已收敛（第 2 步翻转）</b>：通配 import 简名——原索引 {@code LURL;}
 *       非法描述符，统一隐式表后收敛；</li>
 *   <li><b>已收敛（第 3 步翻转）</b>：跨文件未导入简名——原索引 {@code LUploader;}
 *       简名透传，buildJavaMethodKey 引入索引解析回调 + prescan 第三遍后收敛；</li>
 *   <li><b>残余方言袋（不进索引，旧生成器源码侧内部自洽对，见 JvmMethodIds javadoc）</b>：
 *       {@code <clinit>()V}/{@code <field_init>()V}/{@code <init_block>()V} 合成键、
 *       构造器声明/边对的 {@code )V}、外部未解析调用的 {@code )Ljava/lang/Object;}
 *       占位尾——与索引值无交叠，留待后续统一。</li>
 * </ul></p>
 *
 * <p>canonicalAnchors 钉住目标语义：{@link JvmMethodIds#methodNodeId} 对全部
 * case 的输出必须等于 AST 节点 id。</p>
 */
class DescriptorDivergenceLedgerTest {

    private static final String LEDGER_SOURCE =
            "package com.acme.ledger;\n"
            + "import java.util.List;\n"
            + "public class LedgerService {\n"
            + "    public static class Ticket { }\n"
            + "    public void saveBytes(byte[] data) { }\n"
            + "    public void saveMatrix(byte[][] matrix) { }\n"
            + "    public void append(String... parts) { }\n"
            + "    public void tally(List<String> items) { }\n"
            + "    public void issue(Ticket ticket) { }\n"
            + "}\n";

    private static final String STAMP_SOURCE =
            "package com.acme.ledger;\n"
            + "import java.net.*;\n"
            + "import java.time.*;\n"
            + "public class StampService {\n"
            + "    public void stamp(URL url, LocalDateTime when) { }\n"
            + "}\n";

    private static final String UPLOADER_SOURCE =
            "package com.acme.ledger;\n"
            + "public class Uploader { }\n";

    private static final String DISPATCH_SOURCE =
            "package com.acme.ledger;\n"
            + "public class DispatchService {\n"
            + "    public void dispatch(Uploader uploader) { }\n"
            + "}\n";

    // ── 台账基线（探针实测冻结，勿凭推断改动；迁移后随断言翻转更新）────────

    private static final String INDEX_SAVE_BYTES = "com.acme.ledger.LedgerService.saveBytes([B)";
    private static final String AST_SAVE_BYTES   = INDEX_SAVE_BYTES;
    private static final String INDEX_SAVE_MATRIX = "com.acme.ledger.LedgerService.saveMatrix([[B)";
    private static final String AST_SAVE_MATRIX   = INDEX_SAVE_MATRIX;
    private static final String AST_APPEND  = "com.acme.ledger.LedgerService.append([Ljava/lang/String;)";
    private static final String AST_TALLY   = "com.acme.ledger.LedgerService.tally(Ljava/util/List;)";
    private static final String AST_ISSUE   = "com.acme.ledger.LedgerService.issue(Lcom/acme/ledger/LedgerService$Ticket;)";
    private static final String INDEX_STAMP = "com.acme.ledger.StampService.stamp(Ljava/net/URL;Ljava/time/LocalDateTime;)";
    private static final String AST_STAMP   = INDEX_STAMP;
    private static final String INDEX_DISPATCH = "com.acme.ledger.DispatchService.dispatch(Lcom/acme/ledger/Uploader;)";
    private static final String AST_DISPATCH   = INDEX_DISPATCH;

    /**
     * 已收敛组（第 2 步后直接相等）：索引源码登记值与 AST 声明节点 id 逐字符相等，
     * 归一防线在这些值上为恒等（防御性保留）。
     */
    @Test
    void byteArrayAndUnifiedEncoderCasesMatchAstNodeIdsDirectly() {
        Fixture fixture = analyzeFixture();

        assertEquals(Collections.singletonList(INDEX_SAVE_BYTES),
                indexIds(fixture, "com.acme.ledger.LedgerService", "saveBytes"));
        assertEquals(AST_SAVE_BYTES, JvmMethodIds.normalizeIndexId(INDEX_SAVE_BYTES));
        assertTrue(fixture.ledgerGraph.containsKey(AST_SAVE_BYTES),
                "AST 声明节点缺失: " + AST_SAVE_BYTES);

        assertEquals(Collections.singletonList(INDEX_SAVE_MATRIX),
                indexIds(fixture, "com.acme.ledger.LedgerService", "saveMatrix"));
        assertEquals(AST_SAVE_MATRIX, JvmMethodIds.normalizeIndexId(INDEX_SAVE_MATRIX));
        assertTrue(fixture.ledgerGraph.containsKey(AST_SAVE_MATRIX));

        for (String astId : Arrays.asList(AST_APPEND, AST_TALLY, AST_ISSUE)) {
            assertTrue(fixture.ledgerGraph.containsKey(astId), "AST 声明节点缺失: " + astId);
            for (String indexId : indexIds(fixture, "com.acme.ledger.LedgerService",
                    methodNameOf(astId))) {
                assertEquals(astId, indexId, "已收敛 case 两空间应直接相等");
                assertEquals(astId, JvmMethodIds.normalizeIndexId(indexId),
                        "防线在规范值上应为恒等");
            }
        }
    }

    /**
     * 第 2 步翻转组：通配 import 简名。原活分歧（索引 {@code LURL;} 非法描述符），
     * toJvmType 兜底表统一为 JvmMethodIds 隐式表后，索引值与 AST 节点 id 直接相等。
     */
    @Test
    void wildcardImportSimpleNamesConvergeAfterEncoderUnification() {
        Fixture fixture = analyzeFixture();

        assertEquals(Collections.singletonList(INDEX_STAMP),
                indexIds(fixture, "com.acme.ledger.StampService", "stamp"));
        assertEquals(AST_STAMP, INDEX_STAMP, "通配 import 简名两空间应直接相等");
        assertTrue(fixture.stampGraph.containsKey(AST_STAMP),
                "AST 声明节点缺失: " + AST_STAMP);
        assertEquals(AST_STAMP, JvmMethodIds.normalizeIndexId(INDEX_STAMP));
    }

    /**
     * 第 3 步翻转组：跨文件未导入简名。原活分歧（索引简名透传 {@code LUploader;}，
     * 编码器无索引解析回调），buildJavaMethodKey 委托 JvmMethodIds 引入回调 +
     * prescan 拆第三遍（类型全可见后登记方法，消除文件遍历顺序不稳定）后，
     * 索引值与 AST 节点 id 直接相等。
     */
    @Test
    void crossFileUnimportedSimpleNamesConvergeAfterIndexResolverWiring() {
        Fixture fixture = analyzeFixture();

        assertEquals(Collections.singletonList(INDEX_DISPATCH),
                indexIds(fixture, "com.acme.ledger.DispatchService", "dispatch"));
        assertEquals(AST_DISPATCH, INDEX_DISPATCH, "跨文件未导入简名两空间应直接相等");
        assertTrue(fixture.dispatchGraph.containsKey(AST_DISPATCH),
                "AST 声明节点缺失: " + AST_DISPATCH);
        assertEquals(AST_DISPATCH, JvmMethodIds.normalizeIndexId(INDEX_DISPATCH));
        for (String callee : fixture.dispatchGraph.keySet()) {
            assertFalse(callee.contains("LUploader;"),
                    "不得残留简名透传描述符 LUploader;: " + callee);
        }
    }

    /**
     * 规范锚点：JvmMethodIds.methodNodeId（目标语义）对全部 case 的输出必须等于
     * AST 声明节点 id。第 3 步起索引侧 buildJavaMethodKey 与 AST 侧 buildMethodId
     * 均委托该模块——本断言即两侧同源的持续验证。
     */
    @Test
    void canonicalMethodNodeIdMatchesAstNodeIdsForAllCases() {
        Fixture fixture = analyzeFixture();
        Map<String, String> emptyImportMap = Collections.emptyMap();
        java.util.function.UnaryOperator<String> indexResolver =
                type -> MethodCallGraphGenerator.resolveIndexedTypeName(fixture.index, type);

        assertEquals(AST_SAVE_BYTES, JvmMethodIds.methodNodeId(
                "com.acme.ledger.LedgerService", "saveBytes",
                Collections.singletonList("byte[]"), emptyImportMap, indexResolver));
        assertEquals(AST_SAVE_MATRIX, JvmMethodIds.methodNodeId(
                "com.acme.ledger.LedgerService", "saveMatrix",
                Collections.singletonList("byte[][]"), emptyImportMap, indexResolver));
        assertEquals(AST_APPEND, JvmMethodIds.methodNodeId(
                "com.acme.ledger.LedgerService", "append",
                Collections.singletonList("String..."), emptyImportMap, indexResolver));
        assertEquals(AST_TALLY, JvmMethodIds.methodNodeId(
                "com.acme.ledger.LedgerService", "tally",
                Collections.singletonList("List<String>"), emptyImportMap, indexResolver));
        // 内部类简名经索引解析回调归一为 $ 形态
        assertEquals(AST_ISSUE, JvmMethodIds.methodNodeId(
                "com.acme.ledger.LedgerService", "issue",
                Collections.singletonList("Ticket"), emptyImportMap, indexResolver));
        // 第 2 步翻转 case：通配 import 简名（importMap 空）→ 统一隐式表命中合法 FQN
        assertEquals(AST_STAMP, JvmMethodIds.methodNodeId(
                "com.acme.ledger.StampService", "stamp",
                Arrays.asList("URL", "LocalDateTime"), emptyImportMap, indexResolver));
        // 仍开放 case：跨文件未导入简名 → 索引解析回调归一为 FQN（模块目标语义）
        assertEquals(AST_DISPATCH, JvmMethodIds.methodNodeId(
                "com.acme.ledger.DispatchService", "dispatch",
                Collections.singletonList("Uploader"), emptyImportMap, indexResolver));
    }

    // ── 基建 ──────────────────────────────────────────────────────────────

    private static final class Fixture {
        final Map<String, String> index;
        final Map<String, Set<String>> ledgerGraph;
        final Map<String, Set<String>> stampGraph;
        final Map<String, Set<String>> dispatchGraph;

        Fixture(Map<String, String> index,
                Map<String, Set<String>> ledgerGraph,
                Map<String, Set<String>> stampGraph,
                Map<String, Set<String>> dispatchGraph) {
            this.index = index;
            this.ledgerGraph = ledgerGraph;
            this.stampGraph = stampGraph;
            this.dispatchGraph = dispatchGraph;
        }
    }

    private static Fixture analyzeFixture() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("LedgerService.java", LEDGER_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("StampService.java", STAMP_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("Uploader.java", UPLOADER_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("DispatchService.java", DISPATCH_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> index = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(index);
        return new Fixture(index,
                generator.analyzeFile(LEDGER_SOURCE.getBytes(StandardCharsets.UTF_8), "LedgerService"),
                generator.analyzeFile(STAMP_SOURCE.getBytes(StandardCharsets.UTF_8), "StampService"),
                generator.analyzeFile(DISPATCH_SOURCE.getBytes(StandardCharsets.UTF_8), "DispatchService"));
    }

    private static List<String> indexIds(Fixture fixture, String ownerFqn, String methodName) {
        return MethodCallGraphGenerator.methodReferenceTargets(fixture.index, ownerFqn, methodName);
    }

    /** "com.acme.X.m(...)" → "m"（台账基线 id 反查方法名）。 */
    private static String methodNameOf(String astId) {
        int methodStart = astId.lastIndexOf('.', astId.indexOf('('));
        return astId.substring(methodStart + 1, astId.indexOf('('));
    }
}
