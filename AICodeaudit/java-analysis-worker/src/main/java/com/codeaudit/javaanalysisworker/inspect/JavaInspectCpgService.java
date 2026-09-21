package com.codeaudit.javaanalysisworker.inspect;

import com.github.javaparser.ParseProblemException;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.stereotype.Service;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * E-04：单文件 .java 属性图（File/Class/Method/CallSite + CONTAINS/CALLS）。
 */
@Service
public class JavaInspectCpgService {

    static final int MAX_NODES = 2000;
    static final int MAX_EDGES = 4000;

    public InspectCpgResponse inspectClassBytes(String entryName, byte[] classBytes) {
        InspectCpgResponse response = empty(entryName);
        if (classBytes == null || classBytes.length == 0) {
            response.setParseError(true);
            response.setAstText("// 空 class 字节，跳过 Java inspect CPG");
            return response;
        }
        if (classBytes.length > JavaInspectAstService.MAX_SOURCE_CHARS) {
            response.setParseError(true);
            response.setTruncated(true);
            response.setAstText("// class 超过 512 KiB，跳过引擎检视: " + entryName);
            return response;
        }
        try {
            buildFromBytecode(entryName, classBytes, response);
            response.setParseError(false);
            response.setNodeCount(response.getNodes().size());
            response.setEdgeCount(response.getEdges().size());
            return response;
        } catch (Exception error) {
            response.setParseError(true);
            response.setAstText("// ASM 解析失败: " + error.getMessage());
            return response;
        }
    }

    public InspectCpgResponse inspectClassBytesBase64(String entryName, String classBytesBase64) {
        try {
            byte[] bytes = Base64.getDecoder().decode(classBytesBase64 == null ? "" : classBytesBase64);
            return inspectClassBytes(entryName, bytes);
        } catch (IllegalArgumentException invalid) {
            InspectCpgResponse response = empty(entryName);
            response.setParseError(true);
            response.setAstText("// classBytesBase64 无效");
            return response;
        }
    }

    public InspectCpgResponse inspect(String entryName, String sourceText) {
        InspectCpgResponse response = empty(entryName);
        if (sourceText == null || sourceText.trim().isEmpty()) {
            response.setParseError(true);
            response.setAstText("// 空源码，跳过 Java inspect CPG");
            return response;
        }
        if (sourceText.length() > JavaInspectAstService.MAX_SOURCE_CHARS) {
            response.setParseError(true);
            response.setTruncated(true);
            response.setAstText("// 该文件超过 512 KiB，跳过引擎检视: " + entryName);
            return response;
        }
        try {
            CompilationUnit unit = StaticJavaParser.parse(sourceText);
            build(entryName, unit, response);
            response.setParseError(false);
            response.setNodeCount(response.getNodes().size());
            response.setEdgeCount(response.getEdges().size());
            return response;
        } catch (ParseProblemException parseError) {
            response.setParseError(true);
            response.setAstText("// JavaParser 语法错误: " + parseError.getMessage());
            return response;
        }
    }

    private static InspectCpgResponse empty(String entryName) {
        InspectCpgResponse response = new InspectCpgResponse();
        response.setEntryName(entryName);
        response.setLanguage("java");
        response.setTruncated(false);
        return response;
    }

    private static void buildFromBytecode(String entryName, byte[] classBytes, InspectCpgResponse response) {
        String fileId = "file:" + (entryName == null ? "unknown" : entryName);
        addNode(response, fileId, "File", entryName == null ? "unknown" : entryName, null, 1);
        final int[] callSeq = new int[] {0};
        ClassReader reader = new ClassReader(classBytes);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            String typeName;
            String typeId;

            @Override
            public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
                typeName = name.replace('/', '.');
                typeId = "type:" + typeName;
                boolean iface = (access & Opcodes.ACC_INTERFACE) != 0;
                addNode(response, typeId, iface ? "Interface" : "Class", simpleName(name), typeName, null);
                addEdge(response, "CONTAINS", fileId, typeId, "contains");
            }

            @Override
            public MethodVisitor visitMethod(int access, String methodName, String descriptor, String signature, String[] exceptions) {
                if (truncated(response) || typeId == null) {
                    return null;
                }
                String methodId = "method:" + typeName + "." + methodName;
                addNode(response, methodId, "Method", methodName, typeName, null);
                addEdge(response, "CONTAINS", typeId, methodId, "contains");
                return new MethodVisitor(Opcodes.ASM9) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String name, String desc, boolean isInterface) {
                        if (truncated(response) || owner.startsWith("java/lang/")) {
                            return;
                        }
                        callSeq[0]++;
                        String callId = "call:" + callSeq[0];
                        addNode(response, callId, "CallSite", name, typeName, null);
                        addEdge(response, "CONTAINS", methodId, callId, "calls");
                        String target = "ext:" + owner.replace('/', '.') + "." + name;
                        addNode(response, target, "ExternalMethod", name, owner.replace('/', '.'), null);
                        addEdge(response, "CALLS", callId, target, "call");
                    }
                };
            }
        }, ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
    }

    private static String simpleName(String internal) {
        int slash = internal.lastIndexOf('/');
        return slash >= 0 ? internal.substring(slash + 1) : internal;
    }

    private static void build(String entryName, CompilationUnit unit, InspectCpgResponse response) {
        String fileId = "file:" + (entryName == null ? "unknown" : entryName);
        addNode(response, fileId, "File", entryName == null ? "unknown" : entryName, null, 1);
        Map<String, String> methods = new HashMap<String, String>();
        unit.findAll(ClassOrInterfaceDeclaration.class).forEach(type -> {
            if (truncated(response)) {
                return;
            }
            String typeName = type.getNameAsString();
            String typeId = "type:" + typeName;
            Integer typeLine = type.getBegin().isPresent() ? type.getBegin().get().line : null;
            addNode(response, typeId, type.isInterface() ? "Interface" : "Class", typeName, typeName, typeLine);
            addEdge(response, "CONTAINS", fileId, typeId, "contains");
            type.getMethods().forEach(method -> {
                if (truncated(response)) {
                    return;
                }
                String methodId = "method:" + typeName + "." + method.getNameAsString();
                methods.put(typeName + "." + method.getNameAsString(), methodId);
                Integer methodLine = method.getBegin().isPresent() ? method.getBegin().get().line : null;
                addNode(response, methodId, "Method", method.getNameAsString(), typeName, methodLine);
                addEdge(response, "CONTAINS", typeId, methodId, "contains");
            });
        });
        int[] callSeq = new int[] {0};
        unit.findAll(MethodDeclaration.class).forEach(method -> {
            String enclosing = method.findAncestor(ClassOrInterfaceDeclaration.class)
                    .map(ClassOrInterfaceDeclaration::getNameAsString)
                    .orElse("unknown");
            String callerId = "method:" + enclosing + "." + method.getNameAsString();
            method.findAll(MethodCallExpr.class).forEach(call -> {
                if (truncated(response)) {
                    return;
                }
                callSeq[0]++;
                String callId = "call:" + callSeq[0];
                Integer callLine = call.getBegin().isPresent() ? call.getBegin().get().line : null;
                addNode(response, callId, "CallSite", call.getNameAsString(), enclosing, callLine);
                addEdge(response, "CONTAINS", callerId, callId, "calls");
                String local = enclosing + "." + call.getNameAsString();
                String target = methods.get(local);
                if (target == null) {
                    target = "ext:" + call.getNameAsString();
                    addNode(response, target, "ExternalMethod", call.getNameAsString(), null, callLine);
                }
                addEdge(response, "CALLS", callId, target, "call");
            });
        });
    }

    private static boolean truncated(InspectCpgResponse response) {
        if (response.getNodes().size() >= MAX_NODES || response.getEdges().size() >= MAX_EDGES) {
            response.setTruncated(true);
            return true;
        }
        return false;
    }

    private static void addNode(InspectCpgResponse response, String id, String type, String name,
                                String className, Integer line) {
        for (InspectCpgResponse.CpgNode existing : response.getNodes()) {
            if (id.equals(existing.getId())) {
                return;
            }
        }
        if (response.getNodes().size() >= MAX_NODES) {
            response.setTruncated(true);
            return;
        }
        InspectCpgResponse.CpgNode node = new InspectCpgResponse.CpgNode();
        node.setId(id);
        node.setType(type);
        node.setName(name);
        node.setClassName(className);
        node.setLine(line);
        response.getNodes().add(node);
    }

    private static void addEdge(InspectCpgResponse response, String type, String from, String to, String label) {
        if (response.getEdges().size() >= MAX_EDGES) {
            response.setTruncated(true);
            return;
        }
        InspectCpgResponse.CpgEdge edge = new InspectCpgResponse.CpgEdge();
        edge.setType(type);
        edge.setSourceId(from);
        edge.setTargetId(to);
        edge.setLabel(label);
        response.getEdges().add(edge);
    }
}
