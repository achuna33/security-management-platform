package com.codeaudit.code_audit_backend.audit.cpg;

import lombok.Data;
import lombok.Builder;

/**
 * CPG (Code Property Graph) 边
 * 表示节点之间的关系，如调用关系、数据流关系、控制流关系等
 */
@Data
@Builder
public class CPGEdge {
    /**
     * 边类型
     */
    public enum EdgeType {
        CALLS,          // 调用关系
        DATA_FLOW,      // 数据流关系
        CONTROL_FLOW,   // 控制流关系
        INHERITS_FROM,  // 继承关系
        DEPENDS_ON,     // 依赖关系
        ACCESS,         // 访问关系
        ASSIGNMENT      // 赋值关系
    }
    
    private String id;              // 边唯一ID
    private EdgeType type;          // 边类型
    private String sourceId;        // 源节点ID
    private String targetId;        // 目标节点ID
    private String label;           // 边标签
    private String description;     // 边描述
    private int line;               // 行号
    private String modelId;
    private String modelVersion;
    private Double confidence;
    private String reason;
    private boolean synthetic;
    
    /**
     * 创建调用边
     * @param sourceId 源节点ID
     * @param targetId 目标节点ID
     * @param line 行号
     * @return 调用边
     */
    public static CPGEdge createCallsEdge(String sourceId, String targetId, int line) {
        return CPGEdge.builder()
                .id("edge_calls_" + sourceId + "_" + targetId)
                .type(EdgeType.CALLS)
                .sourceId(sourceId)
                .targetId(targetId)
                .label("CALLS")
                .description("Method call relationship")
                .line(line)
                .build();
    }

    public static CPGEdge createSyntheticCallsEdge(String sourceId,
                                                   String targetId,
                                                   int line,
                                                   String modelId,
                                                   String modelVersion,
                                                   double confidence,
                                                   String reason) {
        return CPGEdge.builder()
                .id("edge_calls_synthetic_" + sourceId + "_" + targetId + "_" + modelId)
                .type(EdgeType.CALLS)
                .sourceId(sourceId)
                .targetId(targetId)
                .label("CALLS")
                .description("Synthetic framework-model call")
                .line(line)
                .modelId(modelId)
                .modelVersion(modelVersion)
                .confidence(Double.valueOf(confidence))
                .reason(reason)
                .synthetic(true)
                .build();
    }
    
    /**
     * 创建数据流边
     * @param sourceId 源节点ID
     * @param targetId 目标节点ID
     * @param line 行号
     * @return 数据流边
     */
    public static CPGEdge createDataFlowEdge(String sourceId, String targetId, int line) {
        return CPGEdge.builder()
                .id("edge_dataflow_" + sourceId + "_" + targetId)
                .type(EdgeType.DATA_FLOW)
                .sourceId(sourceId)
                .targetId(targetId)
                .label("DATA_FLOW")
                .description("Data flow relationship")
                .line(line)
                .build();
    }
    
    /**
     * 创建控制流边
     * @param sourceId 源节点ID
     * @param targetId 目标节点ID
     * @param line 行号
     * @return 控制流边
     */
    public static CPGEdge createControlFlowEdge(String sourceId, String targetId, int line) {
        return CPGEdge.builder()
                .id("edge_controlflow_" + sourceId + "_" + targetId)
                .type(EdgeType.CONTROL_FLOW)
                .sourceId(sourceId)
                .targetId(targetId)
                .label("CONTROL_FLOW")
                .description("Control flow relationship")
                .line(line)
                .build();
    }
    
    /**
     * 创建继承边
     * @param sourceId 源节点ID
     * @param targetId 目标节点ID
     * @param line 行号
     * @return 继承边
     */
    public static CPGEdge createInheritsFromEdge(String sourceId, String targetId, int line) {
        return CPGEdge.builder()
                .id("edge_inherits_" + sourceId + "_" + targetId)
                .type(EdgeType.INHERITS_FROM)
                .sourceId(sourceId)
                .targetId(targetId)
                .label("INHERITS_FROM")
                .description("Inheritance relationship")
                .line(line)
                .build();
    }
}
