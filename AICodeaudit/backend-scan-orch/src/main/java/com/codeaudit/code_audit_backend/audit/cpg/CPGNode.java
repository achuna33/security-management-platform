package com.codeaudit.code_audit_backend.audit.cpg;

import lombok.Data;
import lombok.Builder;

/**
 * CPG (Code Property Graph) 节点
 * 表示代码中的各种元素，如类、方法、变量、表达式等
 */
@Data
@Builder
public class CPGNode {
    /**
     * 节点类型
     */
    public enum NodeType {
        methodNode,   // 方法节点
        variableNode  // 变量节点
    }
    
    private String id;              // 节点唯一ID
    private NodeType type;          // 节点类型
    private String name;            // 节点名称
    private String className;       // 类名（如果适用）
    private String belongingMethod;  // 所属在的方法
    private String signature;       // 方法签名（必须为methodNode时才会有这个签名）
    private String typeName;        // 类型名称（如果适用）
    private int line;               // 行号
    private String body;            // 方法体或表达式内容
    private boolean isTainted;      // 是否是污点
    private Long projectId;         // 项目ID
    private String methodName;      // 方法名（如果适用）
    private String parameters;
    
    /**
     * 创建方法节点
     * @param className 类名
     * @param methodName 方法名
     * @param signature 方法签名
     * @param line 行号
     * @param projectId 项目ID
     * @return 方法节点
     */
    public static CPGNode createMethodNode(String className, String methodName, String signature, int line, Long projectId,String belongingMethod,String parameters) {
        return CPGNode.builder()
                .id("method_" + className + "." + methodName)
                .type(NodeType.methodNode)
                .name(methodName)
                .className(className)
                .signature(signature)
                .line(line)
                .projectId(projectId)
                .belongingMethod(belongingMethod)
                .parameters(parameters)
                .build();
    }
    
    /**
     * 创建变量节点
     * @param name 变量名
     * @param typeName 类型名
     * @param line 行号
     * @param projectId 项目ID
     * @return 变量节点
     */
    public static CPGNode createVariableNode(String name, String typeName, int line, Long projectId) {
        return CPGNode.builder()
                .id("var_" + name)
                .type(NodeType.variableNode)
                .name(name)
                .typeName(typeName)
                .line(line)
                .projectId(projectId)
                .build();
    }
}
