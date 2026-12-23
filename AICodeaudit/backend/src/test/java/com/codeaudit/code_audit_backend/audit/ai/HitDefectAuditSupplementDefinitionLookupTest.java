package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 外循环补码链路上的按名查定义与「找不到」口径（与
 * {@link com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodServiceDefinitionLookupTest}
 * 双链路对齐）。
 *
 * <p>此前外循环在零命中时无条件附「已检索全部制品条目，确认不存在该类/文件（可作为排除性证据使用）」——
 * 对 PHP 函数名、Python 的类/方法，条目检索从未按名字查过，这句排除性结论没有依据。
 */
class HitDefectAuditSupplementDefinitionLookupTest {

    @TempDir
    Path tempDir;

    private ProjectArchiveSession open() throws Exception {
        Path artifact = tempDir.resolve("script-project.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(output, "app/helpers.php", "<?php\n"
                    + "function get_user_by_id($id) {\n"
                    + "    return mysqli_query($conn, \"select * from users where id = \" . $id);\n"
                    + "}\n");
            put(output, "users/views.py", "import os\n"
                    + "\n"
                    + "\n"
                    + "class UserService:\n"
                    + "    def query(self, uid):\n"
                    + "        text = \"select * from users where id = \" + str(uid)\n"
                    + "        return db.execute(text)\n");
            put(output, "app/services/UserService.php", "<?php\n"
                    + "namespace App\\Services;\n"
                    + "class UserService {\n"
                    + "    public function find($id) { return $id; }\n"
                    + "}\n");
        }
        return ProjectArchiveSession.open(tempDir.toString(), artifact.getFileName().toString(), null);
    }

    private static void put(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private HitDefectAuditOrchestrator orchestrator(SupplementSourceRouter router) {
        return new HitDefectAuditOrchestrator(
                null, null, new CallChainCodeExtractor(),
                null, null, null, null, null, null, null, null, null,
                router,
                null, null, null, null, null, null, null, null, null, null, null, null, null, null);
    }

    private static CallChainAuditContext ctx(String language) {
        return CallChainAuditContext.builder()
                .defectId(1L)
                .language(language)
                .chainFrames(new ArrayList<>(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("php:vul/sqli/sqli.php#file-scope")
                        .methodName("file-scope")
                        .methodBlock("<?php echo $_GET['x'];")
                        .index(0)
                        .build())))
                .build();
    }

    private static AiAuditAnswerParser.ParsedAiAnswer parsedRequesting(String method) {
        return new AiAuditAnswerParser.ParsedAiAnswer("", null, null, null, null, null, null, null,
                "processing", null, true, null,
                java.util.Arrays.asList(method), false, Collections.emptyList());
    }

    private static final SupplementSourceRouter NULL_ROUTER = new SupplementSourceRouter(
            null, null, null, null, new CallChainCodeExtractor(), null, null);

    private String resolve(CallChainAuditContext ctx, ProjectArchiveSession session, String method,
                           Set<String> signatures, Map<String, Object> stats) {
        return ReflectionTestUtils.invokeMethod(orchestrator(NULL_ROUTER), "resolveSupplementChunks",
                1L, ctx, session, parsedRequesting(method), signatures, stats);
    }

    @Test
    void phpFunctionNameOffChainIsSupplementedAndCountedAsMethodHit() throws Exception {
        try (ProjectArchiveSession session = open()) {
            Set<String> signatures = new HashSet<>();
            Map<String, Object> stats = new HashMap<>();

            String chunk = resolve(ctx("php"), session, "get_user_by_id", signatures, stats);

            assertTrue(chunk != null && chunk.contains("function get_user_by_id($id)"));
            assertTrue(chunk.contains("mysqli_query($conn"));
            assertTrue(chunk.contains("```php"));
            assertEquals(1, stats.get("methodHit"));
            assertEquals(1, signatures.size(), "取到定义才记账");

            // 同一定义再点名（已补集合跨轮延续）：记为已提供，不再回块、也不说「未找到」
            Map<String, Object> stats2 = new HashMap<>();
            String again = resolve(ctx("php"), session, "get_user_by_id", signatures, stats2);
            assertTrue(again == null || again.isEmpty() || again.contains("此前已提供过"));
            assertEquals(0, stats2.getOrDefault("miss", 0));
            assertEquals(1, signatures.size(), "去重命中不重复记账");
        }
    }

    @Test
    void pythonBlockIsNotLabelledAsInterfaceDeclaration() throws Exception {
        try (ProjectArchiveSession session = open()) {
            Map<String, Object> stats = new HashMap<>();

            // 走精确候选回退：内容库未启用时按名查定义取到 def 块（没有花括号）
            String chunk = resolve(ctx("python"), session, "python:users/views.py#UserService.query",
                    new HashSet<>(), stats);

            assertTrue(chunk != null && chunk.contains("def query(self, uid):"));
            assertTrue(chunk.contains("db.execute(text)"));
            assertFalse(chunk.contains("接口/抽象方法声明"));
            assertEquals(1, stats.get("methodHit"));

            // 退化写法：Class.method
            String dotted = resolve(ctx("python"), session, "UserService.query", new HashSet<>(),
                    new HashMap<>());
            assertTrue(dotted != null && dotted.contains("db.execute(text)"));
        }
    }

    @Test
    void sameNameInTwoLanguagesDefinitionsIsListedNotGuessed() throws Exception {
        try (ProjectArchiveSession session = open()) {
            // PHP 与 Python 里各有一个 UserService：按名字只在本语言（python）的索引里找
            String chunk = resolve(ctx("python"), session, "UserService", new HashSet<>(), new HashMap<>());
            assertTrue(chunk != null && chunk.contains("class UserService:"));
            assertFalse(chunk.contains("namespace App\\Services"));
        }
    }

    @Test
    void scriptContextNeverClaimsConfirmedAbsenceFromTheClassIndex() throws Exception {
        try (ProjectArchiveSession session = open()) {
            Map<String, Object> stats = new HashMap<>();

            // PHP 函数名查不到：按定义索引的口径说「不存在」，而不是类索引那句
            String phpAbsent = resolve(ctx("php"), session, "no_such_function_anywhere",
                    new HashSet<>(), stats);
            assertTrue(phpAbsent.contains("无法提供请求方法: no_such_function_anywhere"));
            assertTrue(phpAbsent.contains("已按名字检索归档内全部 PHP 源码的函数 / 方法 / 类"));
            assertTrue(phpAbsent.contains("可作为排除性证据使用：源码里没有这个名字的具名定义"));
            assertFalse(phpAbsent.contains("确认不存在该类/文件"));
            assertEquals(1, stats.get("miss"));

            // 解析不出定义形态的 hint（不是函数、不是类、不是文件）：脚本语言上下文同样不下「确认不存在」结论
            String unparseable = resolve(ctx("python"), session, "{closure:12}", new HashSet<>(),
                    new HashMap<>());
            assertTrue(unparseable.contains("未在项目代码包中找到该方法的实现"));
            assertFalse(unparseable.contains("确认不存在该类/文件"));
        }
    }

    @Test
    void javaContextKeepsTheClassIndexAbsenceClaim() throws Exception {
        try (ProjectArchiveSession session = open()) {
            // Java / C# 等走类名 basename 索引的语言：原有「确认缺失」结论不变
            String chunk = resolve(ctx("java"), session, "com.other.Missing.foo()V",
                    new HashSet<>(), new HashMap<>());
            assertTrue(chunk.contains("确认不存在该类/文件（可作为排除性证据使用"));
        }
    }
}
