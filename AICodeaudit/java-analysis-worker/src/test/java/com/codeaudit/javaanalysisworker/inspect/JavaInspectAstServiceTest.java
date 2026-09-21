package com.codeaudit.javaanalysisworker.inspect;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaInspectAstServiceTest {

    private final JavaInspectAstService service = new JavaInspectAstService();

    @Test
    void dumpsClassAndMethodOutline() {
        InspectAstResponse response = service.inspect("com/example/Demo.java",
                "package com.example;\npublic class Demo {\n  public void hello() {}\n}\n");
        assertFalse(Boolean.TRUE.equals(response.getParseError()));
        assertTrue(response.getAstText().contains("class Demo"));
        assertTrue(response.getAstText().contains("method hello()"));
        assertEquals("java", response.getLanguage());
        assertEquals("javaparser-3.25.8", response.getParser());
    }

    @Test
    void syntaxTreeDumpsParserNodeTypes() {
        InspectAstResponse response = service.inspectSyntaxTree("Demo.java",
                "package com.example;\npublic class Demo {}\n");
        assertFalse(Boolean.TRUE.equals(response.getParseError()));
        assertTrue(response.getAstText().contains("CompilationUnit"));
        assertTrue(response.getAstText().contains("ClassOrInterfaceDeclaration"));
        assertTrue(response.getAstText().contains("SimpleName Demo"));
    }

    @Test
    void classBytesDumpClassAndMethods() {
        org.objectweb.asm.ClassWriter writer = new org.objectweb.asm.ClassWriter(0);
        writer.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC,
                "com/example/Demo", null, "java/lang/Object", null);
        org.objectweb.asm.MethodVisitor mv = writer.visitMethod(
                org.objectweb.asm.Opcodes.ACC_PUBLIC, "hello", "()V", null, null);
        mv.visitCode();
        mv.visitInsn(org.objectweb.asm.Opcodes.RETURN);
        mv.visitMaxs(0, 1);
        mv.visitEnd();
        writer.visitEnd();
        InspectAstResponse response = service.inspectClassBytes("Demo.class", writer.toByteArray());
        assertFalse(Boolean.TRUE.equals(response.getParseError()));
        assertTrue(response.getAstText().contains("class Demo"));
        assertTrue(response.getAstText().contains("method hello"));
        assertEquals("asm-9.7", response.getParser());
    }

    @Test
    void parseErrorReturns200StylePayload() {
        InspectAstResponse response = service.inspect("Broken.java", "class {");
        assertTrue(Boolean.TRUE.equals(response.getParseError()));
        assertTrue(response.getAstText().contains("语法错误"));
    }
}
