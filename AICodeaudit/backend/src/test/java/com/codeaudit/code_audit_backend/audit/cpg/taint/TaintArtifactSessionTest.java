package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintArtifactSessionTest {

    @TempDir
    Path tempDir;

    @Test
    void loadForMethodEntry_readsClassFromNestedDependencyJar() throws Exception {
        Path artifact = tempDir.resolve("source-project.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            putEntry(zos, "libs/dependency-sdk.jar", dependencyJarBytes());
        }

        try (TaintArtifactSession session = TaintArtifactSession.open(
                tempDir.toString(),
                artifact.getFileName().toString(),
                new ClassDecompileCacheService(256L))) {
            TaintArtifactSession.ClassSource source = session.loadForMethodEntry(
                    "com.example.dependency.DependencyService.normalize"
                            + "(Ljava/lang/String;)Ljava/lang/String;");

            assertNotNull(source);
            assertEquals("com.example.dependency.DependencyService", source.parseResult.getClassName());
            assertTrue(source.parseResult.getMethods().stream()
                    .map(CodeParser.MethodInfo::getName)
                    .anyMatch("normalize"::equals));
            assertTrue(source.fullCode.contains("trim"), source.fullCode);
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

        MethodVisitor normalize = writer.visitMethod(Opcodes.ACC_PUBLIC, "normalize",
                "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        normalize.visitCode();
        normalize.visitVarInsn(Opcodes.ALOAD, 1);
        normalize.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                "java/lang/String", "trim", "()Ljava/lang/String;", false);
        normalize.visitInsn(Opcodes.ARETURN);
        normalize.visitMaxs(1, 2);
        normalize.visitEnd();

        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void putEntry(ZipOutputStream zos, String name, byte[] content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content);
        zos.closeEntry();
    }
}
