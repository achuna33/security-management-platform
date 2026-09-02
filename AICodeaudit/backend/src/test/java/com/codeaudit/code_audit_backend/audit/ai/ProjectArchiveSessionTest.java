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
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
}
