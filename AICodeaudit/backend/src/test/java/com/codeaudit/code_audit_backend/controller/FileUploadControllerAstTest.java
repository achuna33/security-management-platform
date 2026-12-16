package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.http.ResponseEntity;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class FileUploadControllerAstTest {

    /** 类名索引服务：lookupEntry 返回 null 走全包扫描 fallback（保持原测试语义）。 */
    private static final com.codeaudit.code_audit_backend.service.ArtifactClassIndexService INDEX_SERVICE =
            org.mockito.Mockito.mock(com.codeaudit.code_audit_backend.service.ArtifactClassIndexService.class);


    @Test
    void looksLikeArchiveEntryHintAcceptsPhpEvenWithoutSlash() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        Method hint = FileUploadController.class.getDeclaredMethod("looksLikeArchiveEntryHint", String.class);
        hint.setAccessible(true);
        assertTrue((Boolean) hint.invoke(controller, "index.php"));
        assertTrue((Boolean) hint.invoke(controller, "vul/sqli/sqli.php"));
        assertFalse((Boolean) hint.invoke(controller, "Index"));
    }

    @Test
    void generateAstIncludesTypeInsnForNewObjectInClassBytecode() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        Method generateAst = FileUploadController.class
                .getDeclaredMethod("generateAST", byte[].class, String.class);
        generateAst.setAccessible(true);

        byte[] classBytes = buildNewProcessBuilderClass();
        String ast = (String) generateAst.invoke(controller, classBytes, "demo/Sample.class");

        assertTrue(ast.contains("TypeInsn: 187 java/lang/ProcessBuilder"), ast);
        assertTrue(ast.contains("MethodInsn: 183 java.lang.ProcessBuilder.<init> (Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"), ast);
    }

    @Test
    void generateJavaSourceAstIncludesTypeInsnForNewObject() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        Method generateJavaSourceAst = FileUploadController.class
                .getDeclaredMethod("generateJavaSourceAST", byte[].class, String.class);
        generateJavaSourceAst.setAccessible(true);

        String source = "package demo;\n"
                + "class Sample {\n"
                + "  void run(String command) {\n"
                + "    new ProcessBuilder(\"cmd\", \"/c\", command);\n"
                + "  }\n"
                + "}\n";
        String ast = (String) generateJavaSourceAst.invoke(
                controller,
                source.getBytes(StandardCharsets.UTF_8),
                "demo/Sample.java");

        assertTrue(ast.contains("TypeInsn: 187 java/lang/ProcessBuilder"), ast);
        assertTrue(ast.contains("MethodInsn: 183 java.lang.ProcessBuilder.<init> (Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"), ast);
    }

    @Test
    void generateJavaSourceAstBindsSuperCallsToParentClass() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        Method generateJavaSourceAst = FileUploadController.class
                .getDeclaredMethod("generateJavaSourceAST", byte[].class, String.class);
        generateJavaSourceAst.setAccessible(true);

        String source = "package demo;\n"
                + "class Parent {\n"
                + "  Parent(String name) {}\n"
                + "  String ping() { return \"ok\"; }\n"
                + "}\n"
                + "class Child extends Parent {\n"
                + "  Child(String name) { super(name); }\n"
                + "  String run() { return super.ping(); }\n"
                + "}\n";
        String ast = (String) generateJavaSourceAst.invoke(
                controller,
                source.getBytes(StandardCharsets.UTF_8),
                "demo/Child.java");

        assertTrue(ast.contains("MethodInsn: 183 demo.Parent.<init> (Ljava/lang/String;)V"), ast);
        assertTrue(ast.contains("MethodInsn: 183 demo.Parent.ping ()Ljava/lang/String;"), ast);
        assertFalse(ast.contains("MethodInsn: 183 java.lang.Object.<init> (Ljava/lang/String;)V"), ast);
        assertFalse(ast.contains("MethodInsn: 183 demo.Child.ping ()Ljava/lang/String;"), ast);
    }

    @Test
    void generateJavaSourceAstTreatsFieldReceiverCallAsInstanceInvocation() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        Method generateJavaSourceAst = FileUploadController.class
                .getDeclaredMethod("generateJavaSourceAST", byte[].class, String.class);
        generateJavaSourceAst.setAccessible(true);

        String source = "package demo;\n"
                + "class Service {\n"
                + "  void run() {}\n"
                + "}\n"
                + "class Holder {\n"
                + "  private Service service;\n"
                + "  void exec() { this.service.run(); }\n"
                + "}\n";
        String ast = (String) generateJavaSourceAst.invoke(
                controller,
                source.getBytes(StandardCharsets.UTF_8),
                "demo/Holder.java");

        assertTrue(ast.contains("FieldInsn: 180 demo.Holder.service Ldemo/Service;"), ast);
        assertTrue(ast.contains("MethodInsn: 182 demo.Service.run ()V"), ast);
        assertFalse(ast.contains("MethodInsn: 184 service.run ()V"), ast);
    }

    @Test
    void getJarFileContent_readsClassFromWebInfClassesZip(@TempDir Path tempDir) throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        setUploadRoot(controller, tempDir);

        String className = "com.interlibsso.servlets.SysMonitorHandle";
        Path zipPath = tempDir.resolve("web-inf.zip");
        writeZip(zipPath, new String[]{"WEB-INF/classes/com/interlibsso/servlets/SysMonitorHandle.class"},
                new byte[][]{buildSimpleClass("com/interlibsso/servlets/SysMonitorHandle")});

        ResponseEntity<?> response = controller.getJarFileContent(
                "web-inf.zip", null, null, false, className, null, null, 0);

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("WEB-INF/classes/com/interlibsso/servlets/SysMonitorHandle.class", body.get("filename"));
        assertTrue(String.valueOf(body.get("content")).contains("class SysMonitorHandle"),
                String.valueOf(body.get("content")));
    }

    @Test
    void getJarFileContent_reusesCachedDecompilation(@TempDir Path tempDir) throws Exception {
        AtomicInteger decompileCount = new AtomicInteger();
        ClassDecompileCacheService cacheService = new ClassDecompileCacheService(256L) {
            // 主路径走 TODO-140 四参执行变体（带归档类查找），override 它才能拦到真实调用
            @Override
            protected String doDecompile(byte[] classBytes, String entryName,
                                         java.util.Map<String, byte[]> companionClasses,
                                         java.util.function.Function<String, byte[]> archiveClassLookup) {
                decompileCount.incrementAndGet();
                return "class CachedSource {}";
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, cacheService, INDEX_SERVICE, null, null, null, null);
        setUploadRoot(controller, tempDir);

        String className = "com.example.CachedSource";
        Path zipPath = tempDir.resolve("cached.zip");
        writeZip(zipPath, new String[]{"com/example/CachedSource.class"},
                new byte[][]{buildSimpleClass("com/example/CachedSource")});

        ResponseEntity<?> first = controller.getJarFileContent(
                "cached.zip", null, null, false, className, null, null, 0);
        ResponseEntity<?> second = controller.getJarFileContent(
                "cached.zip", null, null, false, className, null, null, 0);

        assertEquals(200, first.getStatusCodeValue());
        assertEquals(200, second.getStatusCodeValue());
        assertEquals(1, decompileCount.get());
    }

    @Test
    void getJarFileContent_readsClassFromNestedWebInfLibJarInsideZip(@TempDir Path tempDir) throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, INDEX_SERVICE, null, null, null, null);
        setUploadRoot(controller, tempDir);

        String className = "com.interlibsso.servlets.SysMonitorHandle";
        Path nestedJar = tempDir.resolve("nested.jar");
        writeZip(nestedJar, new String[]{"com/interlibsso/servlets/SysMonitorHandle.class"},
                new byte[][]{buildSimpleClass("com/interlibsso/servlets/SysMonitorHandle")});
        byte[] nestedJarBytes = Files.readAllBytes(nestedJar);

        Path zipPath = tempDir.resolve("web-inf-lib.zip");
        writeZip(zipPath, new String[]{"WEB-INF/lib/interlib.jar"}, new byte[][]{nestedJarBytes});

        ResponseEntity<?> response = controller.getJarFileContent(
                "web-inf-lib.zip", null, null, false, className, null, null, 0);

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("com/interlibsso/servlets/SysMonitorHandle.class", body.get("filename"));
        assertEquals("nested:WEB-INF/lib/interlib.jar", body.get("source"));
        assertTrue(String.valueOf(body.get("content")).contains("class SysMonitorHandle"),
                String.valueOf(body.get("content")));
    }

    @Test
    void getJarFileAst_goEntryForwardsToWorkerAndPassesDumpThrough(@TempDir Path tempDir) throws Exception {
        StringBuilder requested = new StringBuilder();
        GoDeepWorkerClient workerClient = new GoDeepWorkerClient(new GoDeepWorkerProperties(),
                com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.forDirectory("target/test-worker-logs")) {
            @Override
            public com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse astDump(
                    String entryName, String sourceText) {
                requested.append(entryName).append('|').append(sourceText.length());
                com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse dump =
                        new com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse();
                dump.setEntryName(entryName);
                dump.setLanguage("go");
                dump.setAstText("     0  *ast.File {\ndemo FuncDecl\n");
                dump.setParser("go/parser");
                dump.setMode("fprint");
                dump.setParseError(false);
                dump.setTruncated(false);
                return dump;
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null, null, workerClient, null, null);
        setUploadRoot(controller, tempDir);

        String source = "package repo\n\nfunc Find(id string) {}\n";
        Path zipPath = tempDir.resolve("go-project.zip");
        writeZip(zipPath, new String[]{"go_vuln/repository.go"}, new byte[][]{source.getBytes(StandardCharsets.UTF_8)});

        ResponseEntity<?> response = controller.getJarFileAST("go-project.zip", "go_vuln/repository.go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("go_vuln/repository.go", body.get("filename"));
        assertTrue(String.valueOf(body.get("content")).contains("FuncDecl"), String.valueOf(body.get("content")));
        assertEquals("go_vuln/repository.go|" + source.length(), requested.toString());
    }

    @Test
    void getJarFileAst_goParseErrorTextPassesThrough(@TempDir Path tempDir) throws Exception {
        GoDeepWorkerClient workerClient = new GoDeepWorkerClient(new GoDeepWorkerProperties(),
                com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.forDirectory("target/test-worker-logs")) {
            @Override
            public com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse astDump(
                    String entryName, String sourceText) {
                com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse dump =
                        new com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse();
                dump.setAstText("// parse error: expected ';', found '{'");
                dump.setParseError(true);
                return dump;
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null, null, workerClient, null, null);
        setUploadRoot(controller, tempDir);

        Path zipPath = tempDir.resolve("broken.zip");
        writeZip(zipPath, new String[]{"broken.go"}, new byte[][]{"package broken\nfunc ( {\n".getBytes(StandardCharsets.UTF_8)});

        ResponseEntity<?> response = controller.getJarFileAST("broken.zip", "broken.go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertTrue(String.valueOf(body.get("content")).startsWith("// parse error:"),
                String.valueOf(body.get("content")));
    }

    @Test
    void getJarFileAst_workerFailureReturnsReadableTextWithoutErrorStatus(@TempDir Path tempDir) throws Exception {
        GoDeepWorkerClient workerClient = new GoDeepWorkerClient(new GoDeepWorkerProperties(),
                com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.forDirectory("target/test-worker-logs")) {
            @Override
            public com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse astDump(
                    String entryName, String sourceText) {
                throw new IllegalStateException("GO_DEEP Worker 未启用或 endpoint 为空");
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null, null, workerClient, null, null);
        setUploadRoot(controller, tempDir);

        Path zipPath = tempDir.resolve("worker-down.zip");
        writeZip(zipPath, new String[]{"main.go"}, new byte[][]{"package main\n".getBytes(StandardCharsets.UTF_8)});

        ResponseEntity<?> response = controller.getJarFileAST("worker-down.zip", "main.go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertTrue(String.valueOf(body.get("content")).startsWith("// Go AST 暂不可用"),
                String.valueOf(body.get("content")));
    }

    @Test
    void getJarFileAst_goEntryOverSizeSkipsDump(@TempDir Path tempDir) throws Exception {
        StringBuilder calls = new StringBuilder();
        GoDeepWorkerClient workerClient = new GoDeepWorkerClient(new GoDeepWorkerProperties(),
                com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.forDirectory("target/test-worker-logs")) {
            @Override
            public com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse astDump(
                    String entryName, String sourceText) {
                calls.append("called");
                return new com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse();
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null, null, workerClient, null, null);
        setUploadRoot(controller, tempDir);

        byte[] oversized = new byte[512 * 1024 + 1];
        java.util.Arrays.fill(oversized, (byte) 'a');
        Path zipPath = tempDir.resolve("oversize.zip");
        writeZip(zipPath, new String[]{"big.go"}, new byte[][]{oversized});

        ResponseEntity<?> response = controller.getJarFileAST("oversize.zip", "big.go");

        assertEquals(200, response.getStatusCodeValue());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertTrue(String.valueOf(body.get("content")).contains("跳过 go/ast 导出"),
                String.valueOf(body.get("content")));
        assertEquals("", calls.toString());
    }

    private static byte[] buildNewProcessBuilderClass() {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "demo/Sample", null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "(Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/ProcessBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("cmd");
        mv.visitLdcInsn("/c");
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/lang/ProcessBuilder",
                "<init>",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                false);
        mv.visitInsn(Opcodes.POP);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(5, 2);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildSimpleClass(String internalName) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "doGet", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(0, 1);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void writeZip(Path zipPath, String[] entryNames, byte[][] entryBytes) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath))) {
            for (int i = 0; i < entryNames.length; i++) {
                zos.putNextEntry(new ZipEntry(entryNames[i]));
                zos.write(entryBytes[i]);
                zos.closeEntry();
            }
        }
    }

    private static void setUploadRoot(FileUploadController controller, Path uploadRoot) throws Exception {
        Field field = FileUploadController.class.getDeclaredField("uploadFilePath");
        field.setAccessible(true);
        field.set(controller, uploadRoot.toString());
        // resolveUploadPath 经 ArtifactStore 物化桥解析(local=纯本地解析);单测注入本地实现
        com.codeaudit.common.artifact.LocalArtifactStore store =
                new com.codeaudit.common.artifact.LocalArtifactStore(uploadRoot);
        Field storeField = FileUploadController.class.getDeclaredField("artifactStore");
        storeField.setAccessible(true);
        storeField.set(controller, store);
        // resolveUploadPath 委托 healing 服务(规范根缺失时回源迁移);单测注入无回源候选实例
        com.codeaudit.code_audit_backend.service.UploadPathHealingService healing =
                new com.codeaudit.code_audit_backend.service.UploadPathHealingService(
                        store, uploadRoot.toString(), "", emptyFileInfoService());
        Field healingField = FileUploadController.class.getDeclaredField("uploadPathHealingService");
        healingField.setAccessible(true);
        healingField.set(controller, healing);
    }

    private static com.codeaudit.code_audit_backend.service.FileInfoService emptyFileInfoService() {
        return new com.codeaudit.code_audit_backend.service.FileInfoService() {
            @Override
            public com.codeaudit.code_audit_backend.entity.FileInfo saveFileInfo(
                    com.codeaudit.code_audit_backend.entity.FileInfo fileInfo) {
                return fileInfo;
            }

            @Override
            public java.util.Optional<com.codeaudit.code_audit_backend.entity.FileInfo> getFileInfoByUuid(String fileUuid) {
                return java.util.Optional.empty();
            }

            @Override
            public java.util.Optional<com.codeaudit.code_audit_backend.entity.FileInfo> getFileInfoByProjectId(Long projectId) {
                return java.util.Optional.empty();
            }

            @Override
            public java.util.List<com.codeaudit.code_audit_backend.entity.FileInfo> getFileInfosByProjectId(Long projectId) {
                return java.util.Collections.emptyList();
            }

            @Override
            public java.util.List<com.codeaudit.code_audit_backend.entity.FileInfo> getAllFileInfos() {
                return java.util.Collections.emptyList();
            }

            @Override
            public void deleteFileInfoByUuid(String fileUuid) {
            }

            @Override
            public void deleteFileInfoByProjectId(Long projectId) {
            }
        };
    }
}
