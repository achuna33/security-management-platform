package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.codestore.SupplementSourceRouter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 进程内补码链路（内循环）上的按名查定义与「找不到」口径：
 * PHP / Python / Go 的函数名点名此前恒落「未找到」；Python 块因没有花括号被误标成接口声明；
 * 脚本语言上下文里的「不存在」结论此前并没有对应的检索面。
 */
class SupplementMethodServiceDefinitionLookupTest {

    @TempDir
    Path tempDir;

    private SupplementMethodService service;

    @BeforeEach
    void setUp() {
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        service = new SupplementMethodService(extractor,
                new SupplementSourceRouter(null, null, null, null, extractor, null, null));
    }

    private ProjectArchiveSession open() throws Exception {
        Path artifact = tempDir.resolve("script-project.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            put(output, "app/helpers.php", "<?php\n"
                    + "function get_user_by_id($id) {\n"       // line 2
                    + "    return mysqli_query($conn, \"select * from users where id = \" . $id);\n"
                    + "}\n");
            put(output, "users/views.py", "import os\n"
                    + "\n"
                    + "\n"
                    + "class UserService:\n"
                    + "    def query(self, uid):\n"          // line 5
                    + "        text = \"select * from users where id = \" + str(uid)\n"
                    + "        return db.execute(text)\n");
            put(output, "internal/service/service.go", "package service\n"
                    + "\n"
                    + "func Query(sql string) string { return sql }\n");
        }
        return ProjectArchiveSession.open(tempDir.toString(), artifact.getFileName().toString(), null);
    }

    private static void put(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private static CallChainAuditContext ctx(String language) {
        return CallChainAuditContext.builder()
                .defectId(7L)
                .language(language)
                // 链上只有一帧 sink，且它与被点名的函数无关
                .chainFrames(Collections.singletonList(CallChainFrame.builder()
                        .logicalSignature("php:vul/sqli/sqli.php#file-scope")
                        .methodName("file-scope")
                        .methodBlock("<?php echo $_GET['x'];")
                        .fullCode(true)
                        .codeSource(CallChainFrame.CodeSource.PROJECT)
                        .role(CallChainFrame.FrameRole.SINK)
                        .index(0)
                        .build()))
                .build();
    }

    @Test
    void php_functionNameOffChainIsSupplementedFromTheDefinitionIndex() throws Exception {
        try (ProjectArchiveSession session = open()) {
            SupplementMethodResult result = service.resolve(ctx("php"), session,
                    SupplementMethodRequest.builder()
                            .requestedMethods(Collections.singletonList("get_user_by_id"))
                            .build());

            SupplementMethodItem item = result.getItems().get(0);
            assertEquals(SupplementMethodStatus.FOUND, item.getStatus());
            assertTrue(item.getChunk().contains("function get_user_by_id($id)"));
            assertTrue(item.getChunk().contains("mysqli_query($conn"));
            assertTrue(item.getChunk().contains("```php"));
            assertEquals(1, result.getSentThisRound());
            assertEquals(Integer.valueOf(1), result.getStats().get("methodHit"));

            // 同一定义再点名：如实告知已回传，而不是沉默或「不存在」
            SupplementMethodResult again = service.resolve(ctx("php"), session,
                    SupplementMethodRequest.builder()
                            .alreadySupplemented(new java.util.LinkedHashSet<>(item.getResolvedSignature() == null
                                    ? Collections.<String>emptyList() : Collections.singletonList(item.getResolvedSignature())))
                            .requestedMethods(Collections.singletonList("get_user_by_id"))
                            .build());
            assertEquals(SupplementMethodStatus.ALREADY_SENT, again.getItems().get(0).getStatus());
            assertTrue(again.getItems().get(0).getChunk().contains("function get_user_by_id"));
        }
    }

    @Test
    void pythonBlockIsDeliveredAsImplementationNotAsInterfaceDeclaration() throws Exception {
        try (ProjectArchiveSession session = open()) {
            SupplementMethodResult result = service.resolve(ctx("python"), session,
                    SupplementMethodRequest.builder()
                            .requestedMethods(Collections.singletonList("python:users/views.py#UserService.query"))
                            .build());

            SupplementMethodItem item = result.getItems().get(0);
            assertEquals(SupplementMethodStatus.FOUND, item.getStatus());
            assertTrue(item.getChunk().contains("def query(self, uid):"));
            assertTrue(item.getChunk().contains("db.execute(text)"));
            // 整段定义：从 def 行到最后一行体，不是 def 行 ±40 的窗口
            assertTrue(item.getChunk().startsWith("### 补充方法实现: "));
            assertTrue(item.getChunk().contains("```python\n"));
            assertFalse(item.getChunk().contains("接口/抽象方法声明"));
            assertFalse(item.getChunk().contains("勿重复请求该接口签名"));
        }
    }

    @Test
    void goFunctionNameOffChainIsSupplemented() throws Exception {
        try (ProjectArchiveSession session = open()) {
            SupplementMethodResult result = service.resolve(ctx("go"), session,
                    SupplementMethodRequest.builder()
                            .requestedMethods(Collections.singletonList("internal/service.Query func(string) string"))
                            .build());

            SupplementMethodItem item = result.getItems().get(0);
            assertEquals(SupplementMethodStatus.FOUND, item.getStatus());
            assertTrue(item.getChunk().contains("func Query(sql string) string { return sql }"));
            assertTrue(item.getChunk().contains("```go"));
        }
    }

    @Test
    void phpAbsentNameStatesAbsenceOnTheStrengthOfTheDefinitionIndex() throws Exception {
        try (ProjectArchiveSession session = open()) {
            SupplementMethodResult result = service.resolve(ctx("php"), session,
                    SupplementMethodRequest.builder()
                            .requestedMethods(Collections.singletonList("no_such_function_anywhere"))
                            .build());

            SupplementMethodItem item = result.getItems().get(0);
            assertEquals(SupplementMethodStatus.OUT_OF_CLOSURE, item.getStatus());
            assertTrue(item.getMessage().contains("无法提供请求方法: no_such_function_anywhere"));
            assertTrue(item.getMessage().contains("已按名字检索归档内全部 PHP 源码的函数 / 方法 / 类"));
            assertTrue(item.getMessage().contains("可作为排除性证据使用"));
            assertTrue(item.getMessage().contains("嵌套压缩包与外部服务不在检索面内"));
            assertEquals(Integer.valueOf(1), result.getStats().get("miss"));
        }
    }

    @Test
    void javaContextKeepsItsOriginalConservativeWording() throws Exception {
        try (ProjectArchiveSession session = open()) {
            SupplementMethodResult result = service.resolve(ctx("java"), session,
                    SupplementMethodRequest.builder()
                            .requestedMethods(Collections.singletonList("com.other.Missing.foo()V"))
                            .build());

            SupplementMethodItem item = result.getItems().get(0);
            assertEquals(SupplementMethodStatus.OUT_OF_CLOSURE, item.getStatus());
            // 不在按名查定义的范围内：原文案不动
            assertTrue(item.getMessage().contains("本次条目检索未定位到该请求，仍需核实其他命名、生成代码或外部策略；不据此推定适用控制"));
            assertFalse(item.getMessage().contains("排除性证据"));
        }
    }
}
