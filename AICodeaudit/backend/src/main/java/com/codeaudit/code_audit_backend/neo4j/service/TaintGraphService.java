package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.audit.taint.TaintPath;
import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;

/**
 * 污点追踪图形服务
 * 用于将污点传播路径和调用关系存储到Neo4j数据库
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class TaintGraphService {
    private final MethodRepository methodRepository;

    /**
     * 保存污点传播路径到Neo4j
     * <p>
     * 使用 {@code batchMergeMethodNodes} + {@code batchMergeCallRelationships} 替代逐条
     * {@code save()}，与 AST 主链路保持同一写入路径，避免并发下 SDN 级联 save 引入重复节点。
     *
     * @param paths     污点传播路径列表
     * @param projectId 项目ID
     */
    @Transactional
    public void saveTaintPaths(List<TaintPath> paths, Long projectId) {
        log.info("开始保存污点传播路径到Neo4j，项目ID: {}", projectId);

        List<Map<String, Object>> methodMaps = new ArrayList<>();
        List<Map<String, Object>> relMaps = new ArrayList<>();

        for (TaintPath path : paths) {
            Method startMethod = createMethodFromLocation(path.getStartLocation(), projectId);
            Method endMethod = createMethodFromLocation(path.getEndLocation(), projectId);

            methodMaps.add(methodToMap(startMethod));
            methodMaps.add(methodToMap(endMethod));

            Map<String, Object> rel = new HashMap<>();
            rel.put("callerId", startMethod.getId());
            rel.put("calleeId", endMethod.getId());
            relMaps.add(rel);

            log.debug("保存污点传播路径: {} -> {}", startMethod.getId(), endMethod.getId());
        }

        if (!methodMaps.isEmpty()) {
            methodRepository.batchMergeMethodNodes(methodMaps);
            methodRepository.batchMergeCallRelationships(relMaps);
        }

        log.info("污点传播路径保存完成，共保存 {} 条路径", paths.size());
    }

    /**
     * 保存污点来源到Neo4j
     *
     * @param sources   污点来源列表
     * @param projectId 项目ID
     */
    @Transactional
    public void saveTaintSources(List<TaintSource> sources, Long projectId) {
        log.info("开始保存污点来源到Neo4j，项目ID: {}", projectId);

        List<Map<String, Object>> methodMaps = new ArrayList<>();
        for (TaintSource source : sources) {
            Method sourceMethod = createMethodFromSource(source, projectId);
            methodMaps.add(methodToMap(sourceMethod));
            log.debug("保存污点来源: {}, 类型: {}", sourceMethod.getId(), source.getType().name());
        }

        if (!methodMaps.isEmpty()) {
            methodRepository.batchMergeMethodNodes(methodMaps);
        }

        log.info("污点来源保存完成，共保存 {} 个来源", sources.size());
    }

    /**
     * 保存污点变量到Neo4j
     *
     * @param variables 污点变量集合
     * @param projectId 项目ID
     */
    @Transactional
    public void saveTaintVariables(Set<TaintVariable> variables, Long projectId) {
        log.info("开始保存污点变量到Neo4j，项目ID: {}", projectId);

        List<Map<String, Object>> methodMaps = new ArrayList<>();
        for (TaintVariable variable : variables) {
            if (variable.isTainted()) {
                Method variableMethod = createMethodFromVariable(variable, projectId);
                methodMaps.add(methodToMap(variableMethod));
                log.debug("保存污点变量: {}, 来源: {}", variableMethod.getId(), variable.getSource().getType().name());
            }
        }

        if (!methodMaps.isEmpty()) {
            methodRepository.batchMergeMethodNodes(methodMaps);
        }

        log.info("污点变量保存完成，共保存 {} 个变量", methodMaps.size());
    }

    /**
     * 根据代码位置创建方法实体
     */
    private Method createMethodFromLocation(com.codeaudit.code_audit_backend.audit.taint.CodeLocation location, Long projectId) {
        String methodName = location.getMethodName() != null ? location.getMethodName() : "unknownMethod";
        String className = location.getClassName() != null ? location.getClassName() : "unknownClass";
        String methodId = className + "." + methodName + "()V";

        return new Method(methodId, methodName, className, methodName + "()V", projectId);
    }

    /**
     * 根据污点来源创建方法实体
     */
    private Method createMethodFromSource(TaintSource source, Long projectId) {
        String methodName = "taintSource_" + source.getName();
        String className = "TaintSources";
        String methodId = className + "." + methodName + "()V";

        return new Method(methodId, methodName, className, methodName + "()V", projectId);
    }

    /**
     * 根据污点变量创建方法实体
     */
    private Method createMethodFromVariable(TaintVariable variable, Long projectId) {
        String methodName = "taintVariable_" + variable.getName();
        String className = "TaintVariables";
        String methodId = className + "." + methodName + "()V";

        return new Method(methodId, methodName, className, methodName + "()V", projectId);
    }

    /**
     * 将 Method 实体转换为 batchMergeMethodNodes 所需的 Map。
     */
    private Map<String, Object> methodToMap(Method method) {
        Map<String, Object> map = new HashMap<>();
        map.put("id", method.getId());
        map.put("logicalId", method.getLogicalId());
        map.put("name", method.getName());
        map.put("className", method.getClassName());
        map.put("signature", method.getSignature());
        map.put("projectId", method.getProjectId());
        return map;
    }

    /**
     * 根据项目ID查询污点传播路径
     */
    public Iterable<Method> getTaintGraphByProjectId(Long projectId) {
        return methodRepository.findByProjectId(projectId);
    }

    /**
     * 删除项目的污点传播路径
     */
    @Transactional
    public void deleteTaintGraphByProjectId(Long projectId) {
        log.info("删除项目 {} 的污点传播路径", projectId);
        methodRepository.deleteByProjectId(projectId);
    }

    /**
     * 清理所有污点传播路径
     */
    @Transactional
    public void deleteAllTaintGraphs() {
        log.info("清理所有污点传播路径");
        methodRepository.deleteAll();
    }

    /**
     * 获取污点传播图数据，用于前端可视化
     */
    public Map<String, Object> getTaintGraphData(Long projectId) {
        log.info("获取项目 {} 的污点传播图数据", projectId);

        Iterable<Method> methods = methodRepository.findByProjectId(projectId);

        Map<String, Object> graphData = new HashMap<>();
        List<Map<String, Object>> nodes = new ArrayList<>();
        List<Map<String, Object>> edges = new ArrayList<>();

        Set<String> nodeIds = new HashSet<>();

        for (Method method : methods) {
            String nodeId = method.getId();
            if (!nodeIds.contains(nodeId)) {
                Map<String, Object> node = new HashMap<>();
                node.put("id", nodeId);
                node.put("logicalId", method.getLogicalId());
                node.put("label", method.getName());
                node.put("className", method.getClassName());
                node.put("type", "method");
                nodes.add(node);
                nodeIds.add(nodeId);
            }

            for (Method calledMethod : method.getCalledMethods()) {
                String calledNodeId = calledMethod.getId();
                if (!nodeIds.contains(calledNodeId)) {
                    Map<String, Object> calledNode = new HashMap<>();
                    calledNode.put("id", calledNodeId);
                    calledNode.put("logicalId", calledMethod.getLogicalId());
                    calledNode.put("label", calledMethod.getName());
                    calledNode.put("className", calledMethod.getClassName());
                    calledNode.put("type", "method");
                    nodes.add(calledNode);
                    nodeIds.add(calledNodeId);
                }

                Map<String, Object> edge = new HashMap<>();
                edge.put("id", method.getId() + "->" + calledMethod.getId());
                edge.put("source", method.getId());
                edge.put("target", calledMethod.getId());
                edge.put("label", "calls");
                edges.add(edge);
            }
        }

        graphData.put("nodes", nodes);
        graphData.put("edges", edges);
        graphData.put("nodeCount", nodes.size());
        graphData.put("edgeCount", edges.size());

        return graphData;
    }

    /**
     * 清除项目的污点分析结果
     */
    @Transactional
    public void clearTaintGraphData(Long projectId) {
        log.info("清除项目 {} 的污点分析结果", projectId);
        deleteTaintGraphByProjectId(projectId);
    }
}
