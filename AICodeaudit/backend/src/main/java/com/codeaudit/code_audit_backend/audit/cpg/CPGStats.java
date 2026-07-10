package com.codeaudit.code_audit_backend.audit.cpg;

import lombok.Data;

/**
 * CPG (Code Property Graph) 统计信息
 * 包含CPG的各种统计数据
 */
@Data
public class CPGStats {
    private Long projectId;          // 项目ID
    private int nodeCount;           // 节点数量
    private int edgeCount;           // 边数量
    private int classCount;          // 类节点数量
    private int methodCount;         // 方法节点数量
    private int variableCount;       // 变量节点数量
    private int callCount;           // 调用边数量
    private int dataFlowCount;       // 数据流边数量
    private int controlFlowCount;    // 控制流边数量
    private long parsingTime;        // 解析时间（毫秒）
    private String lastUpdated;      // 最后更新时间
    
    /**
     * 获取节点类型分布
     * @return 节点类型分布
     */
    public String getNodeTypeDistribution() {
        return String.format("Classes: %d, Methods: %d, Variables: %d",
                classCount, methodCount, variableCount);
    }
    
    /**
     * 获取边类型分布
     * @return 边类型分布
     */
    public String getEdgeTypeDistribution() {
        return String.format("Calls: %d, Data Flow: %d, Control Flow: %d",
                callCount, dataFlowCount, controlFlowCount);
    }
    
    /**
     * 获取总统计信息
     * @return 总统计信息
     */
    public String getSummary() {
        return String.format("Total nodes: %d, Total edges: %d, Parsing time: %dms",
                nodeCount, edgeCount, parsingTime);
    }
}
