package com.codeaudit.code_audit_backend.controller;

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

    @Test
    void generateAstIncludesTypeInsnForNewObjectInClassBytecode() throws Exception {
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
            @Override
            protected String doDecompile(byte[] classBytes, String entryName) {
                decompileCount.incrementAndGet();
                return "class CachedSource {}";
            }
        };
        FileUploadController controller = new FileUploadController(null, null, null, null, cacheService, null);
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
        FileUploadController controller = new FileUploadController(null, null, null, null, null, null);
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
    }
}
