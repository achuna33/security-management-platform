package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProjectArchiveSessionTest {

    @TempDir
    Path tempDir;

    @Test
    void loadClassSource_returnsWholeJavaWhenHintIsClassFqnOnly() throws Exception {
        Path artifact = tempDir.resolve("order-util.zip");
        String source = "package com.xq.tmall.util;\n"
                + "public final class OrderUtil {\n"
                + "  public OrderUtil(String orderBy, boolean isDesc) { this.orderBy = orderBy; }\n"
                + "  private String orderBy;\n"
                + "}\n";
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "src/main/java/com/xq/tmall/util/OrderUtil.java",
                    source.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            assertTrue(ProjectArchiveSession.looksLikeClassFqnHint("com.xq.tmall.util.OrderUtil"));
            assertTrue(!ProjectArchiveSession.looksLikeClassFqnHint(
                    "com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Z)V"));

            ProjectArchiveSession.TextResourceResult whole = session.loadClassSource(
                    "com.xq.tmall.util.OrderUtil");
            assertNotNull(whole);
            assertTrue(whole.getContent().contains("class OrderUtil"));
            assertTrue(whole.getContent().contains("OrderUtil(String orderBy, boolean isDesc)"));

            ProjectArchiveSession.MethodResolveResult ctor = session.resolveMethodBlock(
                    "com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Z)V");
            assertNotNull(ctor.getMethodBlock());
            assertTrue(ctor.getMethodBlock().contains("OrderUtil(String orderBy, boolean isDesc)")
                    || ctor.getMethodBlock().contains("boolean isDesc"));
        }
    }

    @Test
    void loadXmlResource_returnsMapperXmlByRelativePath() throws Exception {
        Path artifact = tempDir.resolve("mapper-src.zip");
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<mapper namespace=\"com.xq.tmall.dao.ProductOrderMapper\">\n"
                + "  <select id=\"selectOne\">SELECT 1</select>\n"
                + "</mapper>\n";
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "src/main/resources/mybatis/mapper/ProductOrderMapper.xml",
                    xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            assertTrue(ProjectArchiveSession.looksLikeXmlResourceHint(
                    "src/main/resources/mybatis/mapper/ProductOrderMapper.xml"));
            assertTrue(ProjectArchiveSession.looksLikeXmlResourceHint("ProductOrderMapper.xml"));
            assertTrue(!ProjectArchiveSession.looksLikeXmlResourceHint(
                    "com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Z)V"));

            ProjectArchiveSession.TextResourceResult byPath = session.loadXmlResource(
                    "src/main/resources/mybatis/mapper/ProductOrderMapper.xml");
            assertNotNull(byPath);
            assertTrue(byPath.getEntryPath().endsWith("ProductOrderMapper.xml"));
            assertTrue(byPath.getContent().contains("namespace=\"com.xq.tmall.dao.ProductOrderMapper\""));

            ProjectArchiveSession.TextResourceResult byName = session.loadXmlResource(
                    "ProductOrderMapper.xml");
            assertNotNull(byName);
            assertTrue(byName.getContent().contains("SELECT 1"));

            String chunk = ProjectArchiveSession.formatXmlSupplementChunk(
                    byPath.getEntryPath(), byPath.getContent());
            assertTrue(chunk.startsWith("### 补充资源文件:"));
            assertTrue(chunk.contains("```xml"));
        }
    }

    @Test
    void resolveMethodBlock_readsDependencyClassFromNestedJar() throws Exception {
        byte[] dependencyJar = dependencyJarBytes();
        Path artifact = tempDir.resolve("umeng-sdk.aar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "classes.jar", dependencyJar);
        }

        String signature = "com.example.dependency.DependencyService.sanitize"
                + "(Ljava/lang/String;)Ljava/lang/String;";
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.MethodResolveResult result = session.resolveMethodBlock(
                    signature, "classes.jar!com/example/dependency/DependencyService.class");

            assertEquals("com.example.dependency.DependencyService", result.getResolvedClassName());
            assertNotNull(result.getMethodBlock());
            assertTrue(result.getMethodBlock().contains("sanitize"), result.getMethodBlock());
            assertTrue(result.getMethodBlock().contains("trim"), result.getMethodBlock());
            ProjectArchiveSession.MethodResolveResult descriptorMismatch = session.resolveMethodBlock(
                    "com.example.dependency.DependencyService.sanitize(I)Ljava/lang/String;");
            assertNotNull(descriptorMismatch.getMethodBlock());
            assertEquals(1, session.getCachedClassCount());
        }
    }

    @Test
    void open_resolvesStoredUuidWithoutArchiveExtension() throws Exception {
        Path artifact = tempDir.resolve("legacy-artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "classes/com/example/App.java",
                    "package com.example; public class App { public void run() {} }"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "legacy-artifact", new DefaultCodeParser())) {
            ProjectArchiveSession.MethodResolveResult result = session.resolveMethodBlock(
                    "com.example.App.run()V");
            assertTrue(session.isZipReady());
            assertNotNull(result.getMethodBlock());
        }
    }

    @Test
    void resolveMethodBlock_fallsBackFromInnerClassJniNameToOuterJavaSource() throws Exception {
        Path artifact = tempDir.resolve("inner-source.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "com/example/Outer.java", (
                    "package com.example;\n"
                            + "public class Outer {\n"
                            + "  private class Inner {\n"
                            + "    String doSomething(javax.servlet.http.HttpServletRequest request, String input) {\n"
                            + "      return \"safe\";\n"
                            + "    }\n"
                            + "  }\n"
                            + "}\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.MethodResolveResult result = session.resolveMethodBlock(
                    "com.example.Outer$Inner.doSomething("
                            + "Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;");

            assertNotNull(result.getMethodBlock());
            assertTrue(result.getMethodBlock().contains("doSomething"));
            assertTrue(result.getMethodBlock().contains("safe"));
        }
    }

    @Test
    void resolveMethodBlock_decompilesClassWithAnonymousInnerClassContext() throws Exception {
        byte[] dependencyJar = anonymousInnerClassJarBytes();
        Path artifact = tempDir.resolve("anonymous-sdk.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "libs/anonymous-sdk.jar", dependencyJar);
        }

        String signature = "com.example.dependency.AnonymousService.runTask()V";
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.MethodResolveResult result = session.resolveMethodBlock(
                    signature,
                    "libs/anonymous-sdk.jar!com/example/dependency/AnonymousService.class");

            assertEquals("com.example.dependency.AnonymousService", result.getResolvedClassName());
            assertNotNull(result.getMethodBlock());
            assertTrue(result.getMethodBlock().contains("Runnable"), result.getMethodBlock());
            assertTrue(result.getMethodBlock().contains(".run();"), result.getMethodBlock());
        }
    }

    private static byte[] dependencyJarBytes() throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(output)) {
            putEntry(zos,
                    "com/example/dependency/DependencyService.class",
                    dependencyServiceClassBytes());
        }
        return output.toByteArray();
    }

    private static byte[] dependencyServiceClassBytes() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC,
                "com/example/dependency/DependencyService", null, "java/lang/Object", null);

        MethodVisitor constructor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(Opcodes.ALOAD, 0);
        constructor.visitMethodInsn(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(Opcodes.RETURN);
        constructor.visitMaxs(1, 1);
        constructor.visitEnd();

        MethodVisitor sanitize = writer.visitMethod(Opcodes.ACC_PUBLIC, "sanitize",
                "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        sanitize.visitCode();
        sanitize.visitVarInsn(Opcodes.ALOAD, 1);
        sanitize.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                "java/lang/String", "trim", "()Ljava/lang/String;", false);
        sanitize.visitInsn(Opcodes.ARETURN);
        sanitize.visitMaxs(1, 2);
        sanitize.visitEnd();

        writer.visitEnd();
        return writer.toByteArray();
    }

    private byte[] anonymousInnerClassJarBytes() throws Exception {
        Path sourceRoot = tempDir.resolve("anonymous-source");
        Path classesRoot = tempDir.resolve("anonymous-classes");
        Path packageDir = sourceRoot.resolve("com/example/dependency");
        Files.createDirectories(packageDir);
        Files.createDirectories(classesRoot);
        Path sourceFile = packageDir.resolve("AnonymousService.java");
        Files.write(sourceFile, (
                "package com.example.dependency;\n"
                        + "public class AnonymousService {\n"
                        + "  public void runTask() {\n"
                        + "    Runnable task = new Runnable() {\n"
                        + "      public void run() { System.out.println(\"ok\"); }\n"
                        + "    };\n"
                        + "    task.run();\n"
                        + "  }\n"
                        + "}\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "requires a JDK compiler");
        int exitCode = compiler.run(
                null, null, null,
                "-source", "8",
                "-target", "8",
                "-d", classesRoot.toString(),
                sourceFile.toString());
        assertEquals(0, exitCode);

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(output);
             Stream<Path> classFiles = Files.walk(classesRoot)) {
            classFiles.filter(Files::isRegularFile).forEach(path -> {
                try {
                    putEntry(
                            zos,
                            classesRoot.relativize(path).toString().replace('\\', '/'),
                            Files.readAllBytes(path));
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
        }
        return output.toByteArray();
    }

    private static void putEntry(ZipOutputStream zos, String name, byte[] content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content);
        zos.closeEntry();
    }

    // ---- 多语言槽位:Go 源资源回退与参数签名消歧(multi-language-dify-audit-dsl-design.md §6.2) ----

    private static final String GO_SERVICE_SOURCE =
            "package service\n\n"
                    + "func Query(sql string) *Rows { return doQuery(sql) }\n\n"
                    + "func QueryAll(sql string, args []string) *Rows { return doQuery(sql) }\n";

    @Test
    void grepSourceLinesMulti_classifiesTokensInSinglePassWithPerTokenCap() throws Exception {
        Path artifact = tempDir.resolve("multi-grep.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "src/A.java",
                    "callFoo();\ncallBar();\ncallFoo();\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/B.java",
                    "callBar();\nnothing();\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/README.md", "callFoo();\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            java.util.Map<String, java.util.List<ProjectArchiveSession.GrepHit>> hits =
                    session.grepSourceLinesMulti(java.util.Arrays.asList("callFoo", "callBar", "absent"), 100);
            assertEquals(3, hits.size());
            // callFoo 两处（README.md 非源码条目不计——与 grepSourceLines 同口径）
            assertEquals(2, hits.get("callFoo").size());
            assertEquals(2, hits.get("callBar").size());
            assertTrue(hits.get("absent").isEmpty());
            // per-token 上限：cap=1 时 callFoo 截到 1 条、callBar 截到 1 条
            java.util.Map<String, java.util.List<ProjectArchiveSession.GrepHit>> capped =
                    session.grepSourceLinesMulti(java.util.Arrays.asList("callFoo", "callBar"), 1);
            assertEquals(1, capped.get("callFoo").size());
            assertEquals(1, capped.get("callBar").size());
            // 空 token / 未就绪入参防御
            assertTrue(session.grepSourceLinesMulti(java.util.Arrays.asList("  "), 10).isEmpty());
            assertTrue(session.grepSourceLinesMulti(null, 10).isEmpty());
        }
    }

    @Test
    void loadGoSourceResource_returnsFileAndPackageContent() throws Exception {
        Path artifact = tempDir.resolve("go-src.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "internal/service/service.go", GO_SERVICE_SOURCE.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "internal/service/helper.go",
                    "package service\n\nfunc helper() {}\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        // looksLike 判定:Go 文件/包目录命中;逻辑串、JNI、XML、Java FQN 不命中
        assertTrue(ProjectArchiveSession.looksLikeGoSourceHint("internal/service/service.go"));
        assertTrue(ProjectArchiveSession.looksLikeGoSourceHint("internal/service"));
        assertTrue(!ProjectArchiveSession.looksLikeGoSourceHint("go:demo/internal/service#Query func(string) *Rows"));
        assertTrue(!ProjectArchiveSession.looksLikeGoSourceHint("org.example.Foo.bar(Ljava/lang/String;)V"));
        assertTrue(!ProjectArchiveSession.looksLikeGoSourceHint("src/main/resources/Foo.xml"));
        assertTrue(!ProjectArchiveSession.looksLikeGoSourceHint("org.example.Foo"));

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.TextResourceResult file =
                    session.loadGoSourceResource("internal/service/service.go");
            assertNotNull(file);
            assertTrue(file.getContent().contains("func Query(sql string)"));

            ProjectArchiveSession.TextResourceResult pkg =
                    session.loadGoSourceResource("internal/service");
            assertNotNull(pkg);
            assertTrue(pkg.getContent().contains("func Query(sql string)"));
            assertTrue(pkg.getContent().contains("func helper()"));

            String chunk = ProjectArchiveSession.formatGoSourceSupplementChunk(
                    file.getEntryPath(), file.getContent());
            assertTrue(chunk.startsWith("### 补充 Go 源码: "));
            assertTrue(chunk.contains("```go\n"));
        }
    }

    // ---- 多语言槽位:PHP/JS 脚本源文件整文件回退(multi-language-dify-audit-dsl-design.md §6.4/§6.5) ----

    @Test
    void loadScriptSourceResource_returnsPhpAndJsFileContent() throws Exception {
        Path artifact = tempDir.resolve("script-src.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "app/Services/UserService.php",
                    "<?php\nfunction handle($id) { return $id; }\n"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/services/userService.js",
                    "function queryUser(id) { return id; }\nmodule.exports = { queryUser };\n"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/services/types.ts",
                    "export function validate(x: string): boolean { return !!x; }\n"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        // looksLike 判定:脚本扩展命中;逻辑串(含 ':/#')与无扩展目录不命中
        assertTrue(ProjectArchiveSession.looksLikeScriptSourceHint("app/Services/UserService.php"));
        assertTrue(ProjectArchiveSession.looksLikeScriptSourceHint("src/services/userService.js"));
        assertTrue(ProjectArchiveSession.looksLikeScriptSourceHint("src/services/types.ts"));
        assertTrue(!ProjectArchiveSession.looksLikeScriptSourceHint("src/services"));
        assertTrue(!ProjectArchiveSession.looksLikeScriptSourceHint("js:src/x.js#foo#1"));
        assertTrue(!ProjectArchiveSession.looksLikeScriptSourceHint("php:app/Foo.php#bar#1"));
        assertTrue(!ProjectArchiveSession.looksLikeScriptSourceHint("internal/service/service.go"));

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.TextResourceResult php =
                    session.loadScriptSourceResource("app/Services/UserService.php");
            assertNotNull(php);
            assertTrue(php.getContent().contains("function handle"));

            ProjectArchiveSession.TextResourceResult js =
                    session.loadScriptSourceResource("src/services/userService.js");
            assertNotNull(js);
            assertTrue(js.getContent().contains("queryUser"));

            ProjectArchiveSession.TextResourceResult ts =
                    session.loadScriptSourceResource("src/services/types.ts");
            assertNotNull(ts);
            assertTrue(ts.getContent().contains("validate"));

            // 未命中返回 null
            assertNull(session.loadScriptSourceResource("src/notfound.js"));

            // 围栏按扩展名选择
            assertTrue(ProjectArchiveSession.formatScriptSourceSupplementChunk(
                    php.getEntryPath(), php.getContent()).contains("```php\n"));
            assertTrue(ProjectArchiveSession.formatScriptSourceSupplementChunk(
                    js.getEntryPath(), js.getContent()).contains("```javascript\n"));
            assertTrue(ProjectArchiveSession.formatScriptSourceSupplementChunk(
                    ts.getEntryPath(), ts.getContent()).contains("```typescript\n"));
        }
    }

    @Test
    void resolveGoMethodBlock_prefersPackageDirAndReceiver() throws Exception {
        Path artifact = tempDir.resolve("go-disambig.zip");
        String util = "package util\n\n"
                + "func Load(p string) error { return nil }\n";
        String loader = "package loader\n\n"
                + "func Load(p string, opts string) error { return nil }\n";
        String svc = "package svc\n\n"
                + "func (s *Store) Get(k string) string { return s.m[k] }\n\n"
                + "func Get(k string, def string) string { return def }\n";
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "internal/loader/loader.go", loader.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "internal/util/util.go", util.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "internal/svc/svc.go", svc.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            // 跨包同名:无 entryHint 时按 logicalId 包路径尾段优先扫 util/ 目录(而非首个条目 loader/)
            ProjectArchiveSession.MethodResolveResult utilLoad = session.resolveGoMethodBlock(
                    "go:demo/internal/util#Load func(string) error", null, null);
            assertNotNull(utilLoad.getMethodBlock());
            assertTrue(utilLoad.getMethodBlock().contains("func Load(p string) error"));
            assertTrue(!utilLoad.getMethodBlock().contains("opts"));

            // 同文件 方法 vs 包级函数同名:receiver 消歧
            ProjectArchiveSession.MethodResolveResult method = session.resolveGoMethodBlock(
                    "go:demo/internal/svc#Store.Get func(string) string", null, null);
            assertNotNull(method.getMethodBlock());
            assertTrue(method.getMethodBlock().contains("func (s *Store) Get"));

            ProjectArchiveSession.MethodResolveResult pkgFn = session.resolveGoMethodBlock(
                    "go:demo/internal/svc#Get func(string, string) string", null, null);
            assertNotNull(pkgFn.getMethodBlock());
            assertTrue(pkgFn.getMethodBlock().contains("func Get(k string, def string)"));

            // entryHint 定位优先于包目录推断
            ProjectArchiveSession.MethodResolveResult hinted = session.resolveGoMethodBlock(
                    "go:demo/internal/loader#Load func(string, string) error",
                    "internal/loader/loader.go", null);
            assertNotNull(hinted.getMethodBlock());
            assertTrue(hinted.getMethodBlock().contains("opts"));
        }
    }

    // ---- 链外按名查定义：PHP / Python / Go 的源码定义索引 ----

    @Test
    void lookupDefinitions_locatesPhpPythonAndGoDefinitionsByName() throws Exception {
        Path artifact = tempDir.resolve("definitions.zip");
        java.nio.charset.Charset utf8 = java.nio.charset.StandardCharsets.UTF_8;
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "app/helpers.php", ("<?php\n"
                    + "function get_user_by_id($id) {\n"              // line 2
                    + "    return q($id);\n"
                    + "}\n").getBytes(utf8));
            putEntry(zos, "app/models/Order.php", ("<?php\n"
                    + "namespace App\\Models;\n"
                    + "class Order {\n"                                 // line 3
                    + "    public function getUser($id) { return $id; }\n"   // line 4
                    + "}\n"
                    + "class Meta {\n"                                  // line 6
                    + "    public function getUser($id) { return (int) $id; }\n"
                    + "}\n").getBytes(utf8));
            putEntry(zos, "users/views.py", ("class UserService:\n"       // line 1
                    + "    def query(self, uid):\n"                     // line 2
                    + "        return db.execute(uid)\n").getBytes(utf8));
            putEntry(zos, "internal/service/service.go", ("package service\n\n"
                    + "func (s *Store) Get(k string) string { return s.m[k] }\n").getBytes(utf8));
            putEntry(zos, "README.md", "not source\n".getBytes(utf8));
        }

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            assertTrue(session.definitionIndex().getIndexedFiles() >= 4);

            // PHP：文件级函数
            ProjectArchiveSession.DefinitionLookup fn = session.lookupPhpDefinition(null, null, "get_user_by_id");
            assertTrue(fn.isSearched());
            assertFalse(fn.isDefinitelyAbsent());
            assertEquals("app/helpers.php", fn.getEntry());
            assertEquals(Integer.valueOf(2), fn.getLine());
            assertTrue(fn.getBlock().startsWith("function get_user_by_id($id) {"));
            assertTrue(fn.getBlock().trim().endsWith("}"));

            // PHP：类限定收窄到类里的方法（方法名大小写不敏感）
            ProjectArchiveSession.DefinitionLookup method = session.lookupPhpDefinition(null, "order", "GETUSER");
            assertEquals("App\\Models\\Order::getUser", method.getLabel());
            assertEquals(Integer.valueOf(4), method.getLine());
            assertEquals("    public function getUser($id) { return $id; }", method.getBlock());

            // PHP：同名方法两处、没有限定 → 列候选，不猜
            ProjectArchiveSession.DefinitionLookup candidates = session.lookupPhpDefinition(null, null, "getUser");
            assertNull(candidates.getBlock());
            assertEquals(2, candidates.getCandidates().size());
            assertTrue(candidates.getCandidates().get(0).contains("app/models/Order.php:4"));

            // PHP：文件提示写错时不拿文件名推出的类名把真定义滤掉
            ProjectArchiveSession.DefinitionLookup corrected =
                    session.lookupPhpDefinition("app/Wrong.php", null, "get_user_by_id");
            assertEquals("app/helpers.php", corrected.getEntry());

            // PHP：类型声明块
            ProjectArchiveSession.DefinitionLookup type = session.lookupPhpType(null, "Order");
            assertTrue(type.isType());
            assertEquals(Integer.valueOf(3), type.getLine());
            assertTrue(type.getBlock().startsWith("class Order {"));
            assertTrue(type.getBlock().trim().endsWith("}"));
            assertFalse(type.getBlock().contains("class Meta"));

            // Python：限定名取方法；裸类名取整个类块
            ProjectArchiveSession.DefinitionLookup py = session.lookupPythonDefinition(null, "UserService.query");
            assertEquals("    def query(self, uid):\n        return db.execute(uid)", py.getBlock());
            ProjectArchiveSession.DefinitionLookup pyType = session.lookupPythonDefinition(null, "UserService");
            assertTrue(pyType.isType());
            assertTrue(pyType.getBlock().startsWith("class UserService:"));

            // Go：方法（带接收者）复用 Go 方法体解析
            ProjectArchiveSession.DefinitionLookup go = session.lookupGoDefinition(null, "Store", "Get");
            assertEquals("internal/service/service.go", go.getEntry());
            assertEquals("func (s *Store) Get(k string) string { return s.m[k] }", go.getBlock());

            // 不存在：索引完整 → 明确的「未找到」；索引不可用 → 不算数
            assertTrue(session.lookupPythonDefinition(null, "nope").isDefinitelyAbsent());
            assertTrue(session.lookupGoDefinition(null, "Store", "Missing").isDefinitelyAbsent());
            assertFalse(ProjectArchiveSession.DefinitionLookup.notSearched().isDefinitelyAbsent());
            assertFalse(ProjectArchiveSession.DefinitionLookup.notSearched().isSearched());
        }
    }

    @Test
    void lookupDefinitions_reusesTheIndexAcrossSessionsOfTheSameArchive() throws Exception {
        Path artifact = tempDir.resolve("definition-cache.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "app/helpers.php", "<?php\nfunction cached_fn() { return 1; }\n"
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        ProjectArchiveSession.DefinitionLookup first;
        ProjectArchiveSession.DefinitionLookup second;
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            first = session.lookupPhpDefinition(null, null, "cached_fn");
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), null)) {
            second = session.lookupPhpDefinition(null, null, "cached_fn");
        }
        // 同一制品每条漏洞都会新开会话：索引跨会话复用，结果一致
        assertEquals(first.getBlock(), second.getBlock());
        assertTrue(first.getBlock().contains("function cached_fn()"));
    }

    @Test
    void formatScriptSourceSupplementChunk_usesPythonFenceForPyEntries() {
        String chunk = ProjectArchiveSession.formatScriptSourceSupplementChunk(
                "app/views.py", "def f():\n    pass\n");
        assertTrue(chunk.contains("```python\n"));
        assertTrue(!chunk.contains("```javascript"));
    }

    @Test
    void loadGoSourceResource_packageCapTruncatesWithFileList() throws Exception {
        Path artifact = tempDir.resolve("go-cap.zip");
        StringBuilder big = new StringBuilder("package big\n\n");
        while (big.length() < 15000) {
            big.append("// padding line to exceed the package supplement cap\n");
        }
        // 包目录需含 '/'(单段包名与 Java 简单类名无法形态区分,保守拒绝)
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "big/pkg/a.go", big.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "big/pkg/b.go", big.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            ProjectArchiveSession.TextResourceResult pkg = session.loadGoSourceResource("big/pkg");
            assertNotNull(pkg);
            assertTrue(pkg.getContent().contains("已截断"));
            assertTrue(pkg.getContent().contains("big/pkg/b.go"));
            assertTrue(pkg.getContent().length() < 30000);
        }
    }

    // ── round2 修复（2026-11-17，miss-analysis 杠杆 3）：入口源码超限窗口化 ──────

    @Test
    void windowByAnchor_anchorsMiddleAndCapsSize() {
        StringBuilder big = new StringBuilder();
        for (int i = 1; i <= 2000; i++) {
            big.append("line-").append(i).append("-padding-padding-padding\n");
        }
        String out = ProjectArchiveSession.windowByAnchor(big.toString(), 1500, 1024);
        org.junit.jupiter.api.Assertions.assertTrue(out.contains("源码超限已窗口化"), "带窗口化标注头");
        org.junit.jupiter.api.Assertions.assertTrue(out.contains("入口锚点 L1500"), "标注锚点行");
        org.junit.jupiter.api.Assertions.assertTrue(out.contains("line-1500"), "窗口含锚点行");
        org.junit.jupiter.api.Assertions.assertFalse(out.contains("line-1\n"), "锚点远在前部不应出现（头部窗口除外）");
        org.junit.jupiter.api.Assertions.assertTrue(out.length() <= 1024 + 400, "窗口体量受 maxChars 约束+标注开销: " + out.length());
    }

    @Test
    void windowByAnchor_invalidAnchorFallsBackToHeadWindow() {
        StringBuilder big = new StringBuilder();
        for (int i = 1; i <= 3000; i++) {
            big.append("head-line-").append(i).append("\n");
        }
        String out = ProjectArchiveSession.windowByAnchor(big.toString(), 0, 512);
        org.junit.jupiter.api.Assertions.assertTrue(out.contains("head-line-1"), "锚点无效→头部窗口");
        org.junit.jupiter.api.Assertions.assertTrue(out.contains("L1 附近"), "头部窗口标注锚点 L1");
    }

    @Test
    void readEntryTextWindowed_rescuesOversizedEntryThatWholeReadDrops() throws Exception {
        // Umbraco ContentController.cs 实测形态：139KB 大入口，整读(24KB 上限)返回 null
        Path artifact = tempDir.resolve("big-entry.zip");
        StringBuilder big = new StringBuilder();
        for (int i = 1; i <= 4000; i++) {
            big.append("// line ").append(i).append(" —— 目标方法在 L3000 附近\n");
        }
        big.insert(big.indexOf("// line 3000"), "public IActionResult CreateBlueprintFromContent()\n");
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(
                Files.newOutputStream(artifact))) {
            putEntry(zos, "src/Umbraco.Web.BackOffice/Controllers/ContentController.cs",
                    big.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new DefaultCodeParser())) {
            org.junit.jupiter.api.Assertions.assertNull(
                    session.readEntryText("src/Umbraco.Web.BackOffice/Controllers/ContentController.cs", 24 * 1024),
                    "整读超限返回 null（修复前即此形态导致 skipped）");
            String windowed = session.readEntryTextWindowed(
                    "src/Umbraco.Web.BackOffice/Controllers/ContentController.cs", 24 * 1024, 3000);
            org.junit.jupiter.api.Assertions.assertNotNull(windowed, "窗口化读取应成功");
            org.junit.jupiter.api.Assertions.assertTrue(windowed.contains("CreateBlueprintFromContent"),
                    "锚点方法应落在窗口内");
            org.junit.jupiter.api.Assertions.assertTrue(windowed.contains("源码超限已窗口化"));
        }
    }

    // ---- TODO-227 / W2：配置文件可发现（INV-P7）----

    /**
     * 背景：归档检索只扫源码类条目，yml / properties / xml 不在扫描面——巡检 Agent 查不到
     * 制品内的配置（如拦截器区域模式的实际取值），只能凭源码注释推断。开关
     * {@code ai.audit.entry-patrol.config-discovery-enabled} 开启时检索面纳入配置条目；
     * 关闭时行为不变；{@code verify_no_callers} 用的单 token 检索与源码计数始终只看源码。
     */
    @Test
    void 配置文件可发现_开关开启时检索面纳入配置条目_关闭时行为不变() throws Exception {
        Path artifact = tempDir.resolve("cfg.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "src/main/java/com/xq/App.java",
                    "class App { void run() {} }".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/main/resources/application.yml",
                    "mall:\n  console:\n    area-patterns: /api/console/**\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "src/main/webapp/WEB-INF/web.xml",
                    "<web-app><security-constraint/></web-app>".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "cfg.zip", new DefaultCodeParser())) {
            ProjectArchiveSession.setConfigDiscoveryEnabled(false);
            assertTrue(session.listSearchableTextEntryPaths(100).stream()
                    .noneMatch(path -> path.endsWith(".yml")), "开关关闭：配置条目不在检索面");
            assertTrue(session.grepSourceLinesMulti(java.util.Arrays.asList("area-patterns"), 10, true)
                    .get("area-patterns").isEmpty(), "开关关闭：调用方要求纳入配置也不纳入");

            ProjectArchiveSession.setConfigDiscoveryEnabled(true);
            assertTrue(session.listSearchableTextEntryPaths(100).containsAll(java.util.Arrays.asList(
                    "src/main/java/com/xq/App.java", "src/main/resources/application.yml",
                    "src/main/webapp/WEB-INF/web.xml")));
            assertEquals("src/main/resources/application.yml",
                    session.grepSourceLinesMulti(java.util.Arrays.asList("area-patterns"), 10, true)
                            .get("area-patterns").get(0).getEntryPath());
            assertEquals("src/main/webapp/WEB-INF/web.xml",
                    session.grepSourceLinesRegex(java.util.Arrays.asList(
                                    java.util.regex.Pattern.compile("security-constraint")), 10,
                            System.currentTimeMillis() + 5000L, true)
                            .get("security-constraint").get(0).getEntryPath());

            assertTrue(session.grepSourceLines("area-patterns", 10).isEmpty(),
                    "调用点核查（verify_no_callers）口径不变：仍只扫源码");
            assertEquals(1, session.countSourceTextEntries(), "源码计数口径不变");
        } finally {
            ProjectArchiveSession.setConfigDiscoveryEnabled(false);
        }
    }

    /** 配置清单不限文件名前缀：全部 yml / yaml / properties 与 pom.xml、web.xml 都在清单内。 */
    @Test
    void 配置清单不限文件名前缀_含全部yml与properties及pom与webxml() throws Exception {
        Path artifact = tempDir.resolve("cfg-list.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "config/custom-routes.yml", "routes: {}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "deploy/settings.properties", "key=value".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "pom.xml", "<project/>".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "WEB-INF/web.xml", "<web-app/>".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "static/style.css", "body{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            putEntry(zos, "logs/app.log", "x".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "cfg-list.zip", new DefaultCodeParser())) {
            assertEquals(java.util.Arrays.asList("config/custom-routes.yml", "deploy/settings.properties",
                            "pom.xml", "WEB-INF/web.xml"),
                    session.listConfigEntryPaths(50));
        }
    }
}
