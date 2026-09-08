package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;

/**
 * CPG (Code Property Graph) 构建器
 * 负责从解析结果构建CPG图
 */
@Slf4j
public class CPGBuilder {
    
    /**
     * 从解析结果构建CPG
     * @param parseResult 解析结果
     * @param projectId 项目ID
     * @return CPG图
     */
    public CPGGraph buildCPG(CodeParser.ParseResult parseResult, Long projectId) {
        CPGGraph cpgGraph = new CPGGraph();
        cpgGraph.setProjectId(projectId);
        
        // 构建类相关信息
        buildClassInfo(parseResult, cpgGraph, projectId);
        
        // 构建方法相关的分析（不再创建方法节点）
        buildMethodAnalysis(parseResult, cpgGraph, projectId);
        
        // 构建字段相关信息
        buildFieldInfo(parseResult, cpgGraph, projectId);
        
        // 构建变量节点和数据流关系
        buildVariableNodes(parseResult, cpgGraph, projectId);
        
        // 构建依赖关系
        buildDependencyEdges(parseResult, cpgGraph);
        
        log.info("CPG built with {} nodes and {} edges", cpgGraph.getNodeCount(), cpgGraph.getEdgeCount());
        return cpgGraph;
    }
    
    /**
     * 从方法调用图构建CPG
     * @param callGraph 方法调用图
     * @param projectId 项目ID
     * @return CPG图
     */
    public CPGGraph buildCPGFromCallGraph(Map<String, List<String>> callGraph, Long projectId) {
        CPGGraph cpgGraph = new CPGGraph();
        cpgGraph.setProjectId(projectId);
        
        // 不再构建方法节点，直接处理调用关系
        // 这里可以根据需要实现其他类型的节点来表示调用关系
        
        log.info("CPG built from call graph with {} nodes and {} edges", cpgGraph.getNodeCount(), cpgGraph.getEdgeCount());
        return cpgGraph;
    }
    
    /**
     * 构建类相关信息
     * @param parseResult 解析结果
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void buildClassInfo(CodeParser.ParseResult parseResult, CPGGraph cpgGraph, Long projectId) {
        // 不再创建类节点，类信息将作为其他节点的属性
    }
    
    /**
     * 构建方法相关的分析
     * @param parseResult 解析结果
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void buildMethodAnalysis(CodeParser.ParseResult parseResult, CPGGraph cpgGraph, Long projectId) {
        List<CodeParser.MethodInfo> methods = parseResult.getMethods();
        if (methods != null) {
            for (CodeParser.MethodInfo method : methods) {
                // 不再创建方法节点
                
                // 分析方法体中的调用
                analyzeMethodCalls(method, parseResult.getClassName(), cpgGraph, null, projectId);
                
                // 分析方法体中的数据流
                analyzeDataFlow(method, cpgGraph, projectId);
            }
        }
    }
    
    /**
     * 分析方法体中的数据流并构建数据流边
     * @param method 方法信息
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void analyzeDataFlow(CodeParser.MethodInfo method, CPGGraph cpgGraph, Long projectId) {
        // 使用代码解析器分析数据流
        CodeParser parser = new com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser();
        List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method);
        
        for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
            String sourceVar = relation.getSourceVariable();
            String targetVar = relation.getTargetVariable();
            int line = relation.getLine();
            
            // 为源变量创建节点（如果不存在）
            CPGNode sourceNode = findOrCreateVariableNode(sourceVar, cpgGraph, projectId, line, method.getName());
            
            // 为目标变量创建节点（如果不存在）
            CPGNode targetNode = findOrCreateVariableNode(targetVar, cpgGraph, projectId, line, method.getName());
            
            // 创建数据流边
            CPGEdge dataFlowEdge = CPGEdge.builder()
                    .id("dataflow_" + System.currentTimeMillis() + "_" + Math.random())
                    .type(CPGEdge.EdgeType.DATA_FLOW)
                    .sourceId(sourceNode.getId())
                    .targetId(targetNode.getId())
                    .label("DATA_FLOW")
                    .description("Data flow from " + sourceVar + " to " + targetVar)
                    .line(line)
                    .build();
            
            cpgGraph.addEdge(dataFlowEdge);
        }
    }
    
    /**
     * 查找或创建变量节点
     * @param variableName 变量名
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     * @param line 行号
     * @param methodName 方法名
     * @return 变量节点
     */
    private CPGNode findOrCreateVariableNode(String variableName, CPGGraph cpgGraph, Long projectId, int line, String methodName) {
        // 查找现有节点
        for (CPGNode node : cpgGraph.getNodes()) {
            if (node.getType() == CPGNode.NodeType.variableNode && node.getName().equals(variableName)) {
                return node;
            }
        }
        
        // 创建新节点
        CPGNode variableNode = CPGNode.builder()
                .id("var_" + variableName + "_" + System.currentTimeMillis())
                .type(CPGNode.NodeType.variableNode)
                .name(variableName)
                .typeName("unknown") // 简化处理
                .line(line)
                .projectId(projectId)
                .build();
        // 设置方法名
        variableNode.setMethodName(methodName);
        
        cpgGraph.addNode(variableNode);
        return variableNode;
    }
    
    /**
     * 构建字段相关信息
     * @param parseResult 解析结果
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void buildFieldInfo(CodeParser.ParseResult parseResult, CPGGraph cpgGraph, Long projectId) {
        // 不再创建字段节点，字段信息将作为其他节点的属性
    }
    
    /**
     * 构建变量节点和数据流关系
     * @param parseResult 解析结果
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void buildVariableNodes(CodeParser.ParseResult parseResult, CPGGraph cpgGraph, Long projectId) {
        List<com.codeaudit.code_audit_backend.audit.taint.TaintVariable> variables = parseResult.getVariables();
        if (variables != null) {
            for (com.codeaudit.code_audit_backend.audit.taint.TaintVariable variable : variables) {
                CPGNode variableNode = CPGNode.createVariableNode(
                        variable.getName(),
                        variable.getType(),
                        variable.getLocation().getLine(),
                        projectId
                );
                variableNode.setTainted(variable.isTainted());

                cpgGraph.addNode(variableNode);
            }
        }
    }
    
    /**
     * 构建依赖关系
     * @param parseResult 解析结果
     * @param cpgGraph CPG图
     */
    private void buildDependencyEdges(CodeParser.ParseResult parseResult, CPGGraph cpgGraph) {
        Map<String, List<String>> dependencies = parseResult.getDependencies();
        if (dependencies != null && dependencies.containsKey("imports")) {
            List<String> imports = dependencies.get("imports");
            for (String importStmt : imports) {
                // 这里可以构建依赖边
                // 暂时省略具体实现
            }
        }
    }
    
    /**
     * 分析方法体中的调用
     * @param method 方法信息
     * @param className 类名
     * @param cpgGraph CPG图
     * @param methodNode 方法节点（现在为null）
     * @param projectId 项目ID
     */
    private void analyzeMethodCalls(CodeParser.MethodInfo method, String className, CPGGraph cpgGraph, CPGNode methodNode, Long projectId) {
        String body = method.getBody();
        if (body != null) {
            // 简单的方法调用分析
            // 实际实现需要更复杂的解析
            // 这里仅作为示例
            // 由于不再创建方法节点，这里可以直接分析方法体中的调用关系
        }
    }
    

}
