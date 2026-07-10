package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.neo4j.service.TaintGraphService;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * CPG (Code Property Graph) 解析引擎
 * 负责解析Java代码，构建代码属性图，并存储到Neo4j数据库
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class CPGParserEngine {
    
    private final CodeParser codeParser = new DefaultCodeParser();
    private final MethodCallGraphService methodCallGraphService;
    private final TaintGraphService taintGraphService;
    private final CPGNeo4jService cpgNeo4jService;
    private final MethodCallGraphGenerator methodCallGraphGenerator = new MethodCallGraphGenerator();
    private final CPGBuilder cpgBuilder = new CPGBuilder();
    
    /**
     * 解析单个Java文件并构建CPG
     * @param filePath Java文件路径
     * @param projectId 项目ID
     * @return 解析结果
     */
    public CPGParseResult parseFile(String filePath, Long projectId) {
        log.info("Parsing file: {} for project {}", filePath, projectId);
        
        CPGParseResult result = new CPGParseResult();
        long startTime = System.currentTimeMillis();
        
        try {
            // 解析文件
            CodeParser.ParseResult parseResult = codeParser.parseSourceFile(filePath);
            
            // 构建CPG
            CPGGraph cpgGraph = cpgBuilder.buildCPG(parseResult, projectId);
            
            // 保存到Neo4j
            //saveCPGToNeo4j(cpgGraph, projectId);
            
            long parsingTime = System.currentTimeMillis() - startTime;
            result.setSuccess(true);
            result.setMessage("CPG parsing completed successfully");
            result.setCpgGraph(cpgGraph);
            if (cpgGraph != null) {
                result.setNodeCount(cpgGraph.getNodeCount());
                result.setEdgeCount(cpgGraph.getEdgeCount());
            }
            result.setParsingTime(parsingTime);
            
        } catch (Exception e) {
            log.error("Failed to parse file: {}", filePath, e);
            result.setSuccess(false);
            result.setMessage("Failed to parse file: " + e.getMessage());
        }
        
        return result;
    }
    
    /**
     * 解析JAR文件并构建CPG
     * @param jarPath JAR文件路径
     * @param projectId 项目ID
     * @return 解析结果
     */
    public CPGParseResult parseJar(String jarPath, Long projectId) {
        log.info("Parsing JAR file: {} for project {}", jarPath, projectId);
        
        CPGParseResult result = new CPGParseResult();
        long startTime = System.currentTimeMillis();
        
        try {
            // 分析JAR文件的方法调用图
            Map<String, Set<String>> callGraphSet = methodCallGraphGenerator.analyzeJar(jarPath);
            // 转换为List格式
            Map<String, List<String>> callGraph = new HashMap<>();
            for (Map.Entry<String, Set<String>> entry : callGraphSet.entrySet()) {
                callGraph.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
            
            // 构建CPG
            CPGGraph cpgGraph = cpgBuilder.buildCPGFromCallGraph(callGraph, projectId);
            
            // 保存到Neo4j
            saveCPGToNeo4j(cpgGraph, projectId);
            
            long parsingTime = System.currentTimeMillis() - startTime;
            result.setSuccess(true);
            result.setMessage("JAR CPG parsing completed successfully");
            result.setCpgGraph(cpgGraph);
            if (cpgGraph != null) {
                result.setNodeCount(cpgGraph.getNodeCount());
                result.setEdgeCount(cpgGraph.getEdgeCount());
            }
            result.setParsingTime(parsingTime);
            
        } catch (Exception e) {
            log.error("Failed to parse JAR file: {}", jarPath, e);
            result.setSuccess(false);
            result.setMessage("Failed to parse JAR file: " + e.getMessage());
        }
        
        return result;
    }
    
    /**
     * 解析字节码并构建CPG
     * @param bytecode 字节码
     * @param className 类名
     * @param projectId 项目ID
     * @return 解析结果
     */
    public CPGParseResult parseBytecode(byte[] bytecode, String className, Long projectId) {
        log.info("Parsing bytecode for class: {} in project {}", className, projectId);
        
        CPGParseResult result = new CPGParseResult();
        long startTime = System.currentTimeMillis();
        
        try {
            // 解析字节码
            CodeParser.ParseResult parseResult = codeParser.parseBytecode(bytecode);
            
            // 构建CPG
            CPGGraph cpgGraph = cpgBuilder.buildCPG(parseResult, projectId);
            
            // 保存到Neo4j
            //saveCPGToNeo4j(cpgGraph, projectId);
            
            // 同时保存方法调用关系
            Map<String, Set<String>> callGraphSet = methodCallGraphGenerator.analyzeClass(bytecode, className);
            // 转换为List格式
            Map<String, List<String>> callGraph = new HashMap<>();
            for (Map.Entry<String, Set<String>> entry : callGraphSet.entrySet()) {
                callGraph.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
            for (Map.Entry<String, List<String>> entry : callGraph.entrySet()) {
                String methodId = entry.getKey();
                List<String> calledMethods = entry.getValue();
                // 这里可以进一步处理方法调用关系
            }
            
            long parsingTime = System.currentTimeMillis() - startTime;
            result.setSuccess(true);
            result.setMessage("Bytecode CPG parsing completed successfully");
            result.setCpgGraph(cpgGraph);
            if (cpgGraph != null) {
                result.setNodeCount(cpgGraph.getNodeCount());
                result.setEdgeCount(cpgGraph.getEdgeCount());
            }
            result.setParsingTime(parsingTime);
            
        } catch (Exception e) {
            log.error("Failed to parse bytecode for class: {}", className, e);
            result.setSuccess(false);
            result.setMessage("Failed to parse bytecode: " + e.getMessage());
        }
        
        return result;
    }
    
    /**
     * 保存CPG到Neo4j数据库
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void saveCPGToNeo4j(CPGGraph cpgGraph, Long projectId) {
        log.info("Saving CPG to Neo4j for project {}", projectId);
        
        // 保存完整的CPG图（包括所有节点和边关系）
        cpgNeo4jService.saveCPGToNeo4j(cpgGraph, projectId);
        
        // 同时保存方法调用关系（保持向后兼容）
        saveMethodCallGraphInThread(cpgGraph, projectId);
        
        log.info("CPG saved to Neo4j for project {} - {} nodes, {} edges", 
                projectId, cpgGraph.getNodeCount(), cpgGraph.getEdgeCount());
    }
    
    // 线程池，用于执行保存方法调用图的任务
    private final ExecutorService executorService = Executors.newSingleThreadExecutor();
    
    /**
     * 在单独线程中保存方法调用关系到Neo4j（保持向后兼容）
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void saveMethodCallGraphInThread(CPGGraph cpgGraph, Long projectId) {
        // 提交任务到线程池
        Future<?> future = executorService.submit(() -> {
            try {
                saveMethodCallGraph(cpgGraph, projectId);
            } catch (Exception e) {
                log.error("Error in saveMethodCallGraph thread: {}", e.getMessage(), e);
                // 记录文件解析失败
                log.error("File parsing failed: saveMethodCallGraph execution error - {}", e.getMessage());
            }
        });
        
        // 监控任务运行时间，超过5秒强制关闭
        try {
            future.get(5, TimeUnit.SECONDS); // 等待5秒
        } catch (Exception e) {
            log.warn("saveMethodCallGraph task exceeded 5 seconds or failed, canceling...");
            future.cancel(true); // 取消任务
            // 记录文件解析失败
            log.error("File parsing failed: saveMethodCallGraph task timed out or failed");
        }
    }
    
    /**
     * 保存方法调用关系到Neo4j（保持向后兼容）
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    private void saveMethodCallGraph(CPGGraph cpgGraph, Long projectId) {
        try {
            // 先清空该项目的所有方法调用图数据，避免数据冲突
            methodCallGraphService.deleteMethodCallGraphByProjectId(projectId);
            
            // 构建方法调用关系图
            Map<String, Set<String>> callGraph = new HashMap<>();
            
            // 收集所有方法节点和调用关系
            for (CPGNode node : cpgGraph.getNodes()) {
                // 检查线程是否被中断
                if (Thread.currentThread().isInterrupted()) {
                    log.warn("saveMethodCallGraph thread interrupted during node collection, exiting");
                    return;
                }
                
                if (node.getType() == CPGNode.NodeType.methodNode) {
                    // 为该方法创建一个空的调用集合
                    callGraph.put(node.getId(), new HashSet<>());
                }
            }
            
            // 处理边关系，提取方法调用关系
            for (CPGEdge edge : cpgGraph.getEdges()) {
                // 检查线程是否被中断
                if (Thread.currentThread().isInterrupted()) {
                    log.warn("saveMethodCallGraph thread interrupted during edge processing, exiting");
                    return;
                }
                
                if (edge.getType() == CPGEdge.EdgeType.CALLS) {
                    String sourceId = edge.getSourceId();
                    String targetId = edge.getTargetId();
                    
                    // 确保源节点是方法节点
                    CPGNode sourceNode = cpgGraph.findNodeById(sourceId);
                    CPGNode targetNode = cpgGraph.findNodeById(targetId);
                    
                    if (sourceNode != null && targetNode != null && 
                        sourceNode.getType() == CPGNode.NodeType.methodNode && 
                        targetNode.getType() == CPGNode.NodeType.methodNode) {
                        // 添加调用关系
                        callGraph.computeIfAbsent(sourceId, k -> new HashSet<>()).add(targetId);
                    }
                }
            }
            
            // 保存方法调用关系到Neo4j
            for (Map.Entry<String, Set<String>> entry : callGraph.entrySet()) {
                // 检查线程是否被中断
                if (Thread.currentThread().isInterrupted()) {
                    log.warn("saveMethodCallGraph thread interrupted during save, exiting");
                    return;
                }
                
                String methodId = entry.getKey();
                
                // 查找方法节点
                CPGNode methodNode = cpgGraph.findNodeById(methodId);
                if (methodNode != null) {
                    try {
                        // 为方法创建一个临时的字节数组（实际应该从文件中读取）
                        byte[] classBytes = new byte[0];
                        
                        // 保存方法调用关系
                        methodCallGraphService.saveMethodCallGraph(methodCallGraphGenerator, classBytes, methodNode.getClassName(), projectId);
                        
                        log.debug("Saved method call graph for: {}", methodId);
                    } catch (Exception e) {
                        log.error("Failed to save method call graph: {}", methodId, e);
                    }
                }
            }
        } catch (Exception e) {
            log.error("Error in saveMethodCallGraph: {}", e.getMessage(), e);
            // 记录文件解析失败
            log.error("File parsing failed: saveMethodCallGraph execution error - {}", e.getMessage());
        }
    }
    
    /**
     * 关闭线程池，释放资源
     */
    public void shutdown() {
        log.info("Shutting down executor service");
        executorService.shutdown();
        try {
            if (!executorService.awaitTermination(5, TimeUnit.SECONDS)) {
                executorService.shutdownNow();
            }
        } catch (InterruptedException e) {
            log.error("Interrupted while shutting down executor service: {}", e.getMessage());
            executorService.shutdownNow();
        }
    }
    
    /**
     * 从CPG节点创建Method实体
     * @param node CPG节点
     * @param projectId 项目ID
     * @return Method实体
     */
    private Method createMethodFromNode(CPGNode node, Long projectId) {
        String logicalId = node.getClassName() + "." + node.getName() + "()V";
        return new Method(
                logicalId,
                node.getName(),
                node.getClassName(),
                node.getName() + "()V",
                projectId
        );
    }
    
    /**
     * 清理项目的CPG数据
     * @param projectId 项目ID
     */
    public void clearCPG(Long projectId) {
        log.info("Clearing CPG data for project {}", projectId);
        methodCallGraphService.deleteMethodCallGraphByProjectId(projectId);
        taintGraphService.deleteTaintGraphByProjectId(projectId);
        cpgNeo4jService.deleteCPGByProjectId(projectId);
    }
    
    /**
     * 获取CPG统计信息
     * @param projectId 项目ID
     * @return 统计信息
     */
    public CPGStats getCPGStats(Long projectId) {
        log.info("Getting CPG stats for project {}", projectId);
        
        CPGStats stats = new CPGStats();
        
        // 从新的CPG存储中获取统计信息
        Iterable<com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jNode> cpgNodes = cpgNeo4jService.getCPGByProjectId(projectId);
        
        int nodeCount = 0;
        int edgeCount = 0;
        
        for (com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jNode node : cpgNodes) {
            nodeCount++;
            edgeCount += node.getRelationships().size();
        }
        
        // 如果新存储中没有数据，回退到旧的方法调用图统计
        if (nodeCount == 0) {
            Iterable<Method> methods = methodCallGraphService.getMethodCallGraphByProjectId(projectId);
            for (Method method : methods) {
                nodeCount++;
                edgeCount += method.getCalledMethods().size();
            }
        }
        
        stats.setNodeCount(nodeCount);
        stats.setEdgeCount(edgeCount);
        stats.setProjectId(projectId);
        
        return stats;
    }
}
