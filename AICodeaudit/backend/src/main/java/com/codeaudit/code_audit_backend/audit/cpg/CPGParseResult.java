package com.codeaudit.code_audit_backend.audit.cpg;

import lombok.Data;

/**
 * CPG (Code Property Graph) 解析结果
 * 包含解析状态和结果数据
 */
@Data
public class CPGParseResult {
    private boolean success;         // 解析是否成功
    private String message;          // 解析消息
    private CPGGraph cpgGraph;       // 构建的CPG图
    private int nodeCount;           // 节点数量
    private int edgeCount;           // 边数量
    private long parsingTime;        // 解析时间（毫秒）
    
    /**
     * 创建成功的解析结果
     * @param cpgGraph CPG图
     * @param parsingTime 解析时间
     * @return 解析结果
     */
    public static CPGParseResult createSuccess(CPGGraph cpgGraph, long parsingTime) {
        CPGParseResult result = new CPGParseResult();
        result.setSuccess(true);
        result.setMessage("CPG parsing completed successfully");
        result.setCpgGraph(cpgGraph);
        if (cpgGraph != null) {
            result.setNodeCount(cpgGraph.getNodeCount());
            result.setEdgeCount(cpgGraph.getEdgeCount());
        }
        result.setParsingTime(parsingTime);
        return result;
    }
    
    /**
     * 创建失败的解析结果
     * @param message 错误消息
     * @return 解析结果
     */
    public static CPGParseResult createFailure(String message) {
        CPGParseResult result = new CPGParseResult();
        result.setSuccess(false);
        result.setMessage(message);
        return result;
    }
}
