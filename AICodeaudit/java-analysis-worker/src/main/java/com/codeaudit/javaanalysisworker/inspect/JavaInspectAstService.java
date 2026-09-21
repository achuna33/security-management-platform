package com.codeaudit.javaanalysisworker.inspect;

import com.github.javaparser.ParseProblemException;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import com.github.javaparser.ast.body.EnumDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.Name;
import com.github.javaparser.ast.expr.SimpleName;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.Node;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.stereotype.Service;

import java.util.Base64;

/**
 * E-04 第一刀：单文件 .java 结构树大纲（JavaParser），语法错误 200 + parseError。
 */
@Service
public class JavaInspectAstService {

    static final int MAX_SOURCE_CHARS = 512 * 1024;
    static final String PARSER = "javaparser-3.25.8";

    public InspectAstResponse inspectSyntaxTree(String entryName, String sourceText) {
        return inspect(entryName, sourceText, true);
    }

    public InspectAstResponse inspect(String entryName, String sourceText) {
        return inspect(entryName, sourceText, false);
    }

    public InspectAstResponse inspectClassBytesBase64(String entryName, String classBytesBase64) {
        try {
            byte[] bytes = Base64.getDecoder().decode(classBytesBase64 == null ? "" : classBytesBase64);
            return inspectClassBytes(entryName, bytes);
        } catch (IllegalArgumentException invalid) {
            InspectAstResponse response = base(entryName);
            response.setParseError(true);
            response.setParser("asm-9.7");
            response.setAstText("// classBytesBase64 无效");
            return response;
        }
    }

    public InspectAstResponse inspectClassBytes(String entryName, byte[] classBytes) {
        InspectAstResponse response = base(entryName);
        response.setParser("asm-9.7");
        if (classBytes == null || classBytes.length == 0) {
            response.setParseError(true);
            response.setAstText("// 空 class 字节，跳过 Java inspect AST");
            return response;
        }
        if (classBytes.length > MAX_SOURCE_CHARS) {
            response.setParseError(true);
            response.setTruncated(true);
            response.setAstText("// class 超过 512 KiB，跳过引擎检视: " + entryName);
            return response;
        }
        try {
            response.setParseError(false);
            response.setAstText(renderBytecode(classBytes));
            return response;
        } catch (Exception error) {
            response.setParseError(true);
            response.setAstText("// ASM 解析失败: " + error.getMessage());
            return response;
        }
    }

    private static InspectAstResponse base(String entryName) {
        InspectAstResponse response = new InspectAstResponse();
        response.setEntryName(entryName);
        response.setLanguage("java");
        response.setTruncated(false);
        return response;
    }

    private InspectAstResponse inspect(String entryName, String sourceText, boolean syntaxTree) {
        InspectAstResponse response = new InspectAstResponse();
        response.setEntryName(entryName);
        response.setLanguage("java");
        response.setParser(PARSER);
        response.setTruncated(false);
        if (sourceText == null || sourceText.trim().isEmpty()) {
            response.setParseError(true);
            response.setAstText("// 空源码，跳过 Java inspect AST");
            return response;
        }
        if (sourceText.length() > MAX_SOURCE_CHARS) {
            response.setParseError(true);
            response.setTruncated(true);
            response.setAstText("// 该文件超过 512 KiB，跳过引擎检视: " + entryName);
            return response;
        }
        try {
            CompilationUnit unit = StaticJavaParser.parse(sourceText);
            response.setParseError(false);
            response.setAstText(syntaxTree ? renderSyntax(unit) : render(unit));
            return response;
        } catch (ParseProblemException parseError) {
            response.setParseError(true);
            response.setAstText("// JavaParser 语法错误: " + parseError.getMessage());
            return response;
        }
    }

    static String render(CompilationUnit unit) {
        StringBuilder out = new StringBuilder();
        out.append("CompilationUnit");
        unit.getPackageDeclaration().ifPresent(pkg ->
                out.append('\n').append("  package ").append(pkg.getNameAsString()));
        unit.findAll(ClassOrInterfaceDeclaration.class).forEach(type -> {
            out.append('\n').append("  ").append(type.isInterface() ? "interface " : "class ")
                    .append(type.getNameAsString());
            type.getMethods().forEach(method -> appendMethod(out, method));
            type.getConstructors().forEach(ctor -> appendCtor(out, ctor));
        });
        unit.findAll(EnumDeclaration.class).forEach(type -> {
            out.append('\n').append("  enum ").append(type.getNameAsString());
            type.getMethods().forEach(method -> appendMethod(out, method));
        });
        return out.toString();
    }

    private static void appendMethod(StringBuilder out, MethodDeclaration method) {
        out.append('\n').append("    method ").append(method.getNameAsString()).append("()");
    }

    private static void appendCtor(StringBuilder out, ConstructorDeclaration ctor) {
        out.append('\n').append("    ctor ").append(ctor.getNameAsString()).append("()");
    }

    static String renderSyntax(Node node) {
        StringBuilder out = new StringBuilder();
        dumpSyntax(node, 0, out);
        return out.toString();
    }

    static String renderBytecode(byte[] classBytes) {
        StringBuilder out = new StringBuilder();
        ClassReader reader = new ClassReader(classBytes);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
                boolean iface = (access & Opcodes.ACC_INTERFACE) != 0;
                int slash = name.lastIndexOf('/');
                String simple = slash >= 0 ? name.substring(slash + 1) : name;
                out.append("ClassFile\n  ").append(iface ? "interface " : "class ").append(simple);
            }

            @Override
            public MethodVisitor visitMethod(int access, String methodName, String descriptor, String signature, String[] exceptions) {
                out.append("\n    method ").append(methodName).append(descriptor);
                return null;
            }
        }, ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
        return out.toString();
    }

    private static void dumpSyntax(Node node, int depth, StringBuilder out) {
        for (int i = 0; i < depth; i++) {
            out.append("  ");
        }
        out.append(node.getClass().getSimpleName());
        if (node instanceof SimpleName) {
            out.append(' ').append(((SimpleName) node).asString());
        } else if (node instanceof Name) {
            out.append(' ').append(((Name) node).asString());
        } else if (node instanceof StringLiteralExpr) {
            out.append(' ').append(((StringLiteralExpr) node).asString());
        }
        out.append('\n');
        for (Node child : node.getChildNodes()) {
            dumpSyntax(child, depth + 1, out);
        }
    }
}
