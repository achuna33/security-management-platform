package com.codeaudit.code_audit_backend.neo4j.service;

import com.codeaudit.code_audit_backend.audit.cpg.CPGEdge;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.CPGNode;
import com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jNode;
import com.codeaudit.code_audit_backend.neo4j.entity.CPGNeo4jRelationship;
import com.codeaudit.code_audit_backend.neo4j.repository.CPGNeo4jNodeRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class CPGNeo4jService {

    private final CPGNeo4jNodeRepository cpgNeo4jNodeRepository;

    /**
     * 保存完整的CPG图到Neo4j数据库
     * @param cpgGraph CPG图
     * @param projectId 项目ID
     */
    @Transactional
    public void saveCPGToNeo4j(CPGGraph cpgGraph, Long projectId) {
        log.info("Saving complete CPG to Neo4j for project {}", projectId);

        // 先删除该项目的所有CPG数据，避免数据冲突
        //cpgNeo4jNodeRepository.deleteByProjectId(projectId);

        // 用于存储已创建的节点，避免重复创建
        Map<String, CPGNeo4jNode> nodeMap = new HashMap<>();

        // 1. 保存所有节点（跳过METHOD类型的节点）
        for (CPGNode node : cpgGraph.getNodes()) {
            
            // 创建唯一的节点ID，包含项目ID
            String uniqueNodeId =  node.getId();
            
            // 提取方法名（如果节点有方法信息）
            String methodName = node.getMethodName();
            
            CPGNeo4jNode neo4jNode = new CPGNeo4jNode(
                    uniqueNodeId,
                    node.getType().name(),
                    node.getName(),
                    node.getClassName(),
                    node.getBelongingMethod(),
                    node.getSignature(),
                    node.getTypeName(),
                    node.getLine(),
                    node.getBody(),
                    node.isTainted(),
                    projectId,
                    methodName,
                    node.getParameters()
            );

            // 保存节点并添加到映射
            CPGNeo4jNode savedNode = cpgNeo4jNodeRepository.save(neo4jNode);
            nodeMap.put(node.getId(), savedNode);
        }

        log.info("Saved {} nodes to Neo4j", nodeMap.size());

        // 2. 保存所有边关系
        for (CPGEdge edge : cpgGraph.getEdges()) {
            String sourceNodeId = edge.getSourceId();
            String targetNodeId = edge.getTargetId();

            // 确保源节点和目标节点都存在
            if (nodeMap.containsKey(sourceNodeId) && nodeMap.containsKey(targetNodeId)) {
                CPGNeo4jNode sourceNode = nodeMap.get(sourceNodeId);
                CPGNeo4jNode targetNode = nodeMap.get(targetNodeId);

                // 创建唯一的关系ID
                String uniqueRelationshipId = projectId + ":" + edge.getId();

                // 创建关系
                CPGNeo4jRelationship relationship = new CPGNeo4jRelationship(
                        uniqueRelationshipId,
                        edge.getType().name(),
                        edge.getLabel(),
                        edge.getDescription(),
                        edge.getLine(),
                        targetNode
                );

                // 添加关系到源节点
                sourceNode.getRelationships().add(relationship);

                // 更新源节点
                cpgNeo4jNodeRepository.save(sourceNode);
            }
        }

        log.info("Saved CPG to Neo4j for project {} - {} nodes, {} edges",
                projectId, cpgGraph.getNodeCount(), cpgGraph.getEdgeCount());
    }

    /**
     * 根据项目ID查询CPG图
     * @param projectId 项目ID
     * @return CPG节点列表
     */
    public Iterable<CPGNeo4jNode> getCPGByProjectId(Long projectId) {
        return cpgNeo4jNodeRepository.findByProjectId(projectId);
    }

    /**
     * 删除项目的CPG数据
     * @param projectId 项目ID
     */
    @Transactional
    public void deleteCPGByProjectId(Long projectId) {
        cpgNeo4jNodeRepository.deleteByProjectId(projectId);
        log.info("Deleted CPG data for project {}", projectId);
    }

    /**
     * 删除所有CPG数据
     */
    @Transactional
    public void deleteAllCPG() {
        cpgNeo4jNodeRepository.deleteAll();
        log.info("Deleted all CPG data");
    }
}
