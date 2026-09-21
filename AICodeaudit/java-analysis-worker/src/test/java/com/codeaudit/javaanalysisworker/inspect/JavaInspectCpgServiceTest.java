package com.codeaudit.javaanalysisworker.inspect;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaInspectCpgServiceTest {

    private final JavaInspectCpgService service = new JavaInspectCpgService();

    @Test
    void buildsFileClassMethodAndCallEdges() {
        InspectCpgResponse response = service.inspect("Demo.java",
                "class Demo { void hello() { world(); } void world() {} }");
        assertFalse(Boolean.TRUE.equals(response.getParseError()));
        assertTrue(response.getNodeCount() >= 4);
        assertTrue(response.getEdgeCount() >= 3);
        boolean hasClass = false;
        boolean hasCall = false;
        for (InspectCpgResponse.CpgNode node : response.getNodes()) {
            if ("Class".equals(node.getType()) && "Demo".equals(node.getName())) {
                hasClass = true;
            }
            if ("CallSite".equals(node.getType()) && "world".equals(node.getName())) {
                hasCall = true;
            }
        }
        assertTrue(hasClass);
        assertTrue(hasCall);
        assertEquals("java", response.getLanguage());
    }

    @Test
    void buildsGraphFromClassBytes() {
        org.objectweb.asm.ClassWriter writer = new org.objectweb.asm.ClassWriter(0);
        writer.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC,
                "com/example/Demo", null, "java/lang/Object", null);
        org.objectweb.asm.MethodVisitor mv = writer.visitMethod(
                org.objectweb.asm.Opcodes.ACC_PUBLIC, "hello", "()V", null, null);
        mv.visitCode();
        mv.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESTATIC, "com/example/Util", "world", "()V", false);
        mv.visitInsn(org.objectweb.asm.Opcodes.RETURN);
        mv.visitMaxs(0, 1);
        mv.visitEnd();
        writer.visitEnd();
        InspectCpgResponse response = service.inspectClassBytes("com/example/Demo.class", writer.toByteArray());
        assertFalse(Boolean.TRUE.equals(response.getParseError()));
        boolean hasClass = false;
        boolean hasCall = false;
        for (InspectCpgResponse.CpgNode node : response.getNodes()) {
            if ("Class".equals(node.getType()) && "Demo".equals(node.getName())) {
                hasClass = true;
            }
            if ("CallSite".equals(node.getType()) && "world".equals(node.getName())) {
                hasCall = true;
            }
        }
        assertTrue(hasClass);
        assertTrue(hasCall);
    }
}
