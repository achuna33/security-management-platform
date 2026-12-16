package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintBindingCause;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CPG (Code Property Graph) 图结构
 * 包含所有节点和边
 */
@Data
public class CPGGraph {
    private List<CPGNode> nodes = new ArrayList<>();
    private List<CPGEdge> edges = new ArrayList<>();
    private String projectName;
    private Long projectId;
    private Boolean isContinue;
    /**
     * 当 isContinue=true 时，记录调用下一跳方法时哪些实参位置被污染（0-based 索引）。
     * 用于跨跳传递污点状态：下一跳只把这些索引对应的形参设为污点源。
     */
    private List<Integer> taintedArgIndices = new ArrayList<>();

    /**
     * 污染实参下标 → 变量名（方案 2 跨跳传递；方案 1 可忽略）。
     */
    private Map<Integer, String> taintedArgVarNames = new LinkedHashMap<>();

    /**
     * 污染实参下标 → 类型（B5：跨跳弱绑定的类型校验用；未知类型为 "&lt;unknown&gt;" 或 null）。
     */
    private Map<Integer, String> taintedArgVarTypes = new LinkedHashMap<>();

    /**
     * TODO-209/J1：污染实参下标 → 容器键位投影（全键位视图：键/位 → 污/净；List 位序用纯数字键）。
     * ⊤ / 未注册 / 空视图 → 无条目（接收跳整体保守）。flag audit.taint-tracking.container-hop.enabled。
     */
    private Map<Integer, Map<String, Boolean>> taintedArgContainerProjections = new LinkedHashMap<>();

    /**
     * TODO-210/J2（D14）字段槽投影：本类字段名 → 污点（只含污字段，单向加污；receiver 折叠
     * 裸名，消费侧弱绑定降信）。flag audit.taint-tracking.field-hop-enabled。
     */
    private Map<String, Boolean> taintedFieldProjection = new LinkedHashMap<>();

    /** True when the hop used all parameters because no explicit external Source was proven. */
    private boolean assumedTaintSource;

    /** True when a continuing hop could not bind taint to a concrete callee argument index. */
    private boolean incompleteTaintBinding;

    /** 证据层：本跳内有污点流在净化函数（sanitizer）处被截断，供多跳 SANITIZED 判定。 */
    private boolean sanitizerIntercepted;

    /** 入口层：链首入口分类（SourceClassifier.SourceKind 名称，仅链首跳有值）。 */
    private String sourceKind;

    /** TODO-138：链首 Web 输入源细档类别（TaintSource.SourceType 名称集合，仅链首跳有值）。 */
    private java.util.Set<String> sourceCategories;

    /**
     * 本跳源 API 证据（@RequestParam / getHeader / ZipEntry.getName …，逐跳均可能有值）：
     * 链轨迹累计成全链并集后，供 sourceRequired 规则的落库前源闸门匹配。
     */
    private java.util.Set<String> sourceApiEvidence;

    /** 本跳绑定/续链失败的具体原因（NONE=未失败或未判定），供诊断与断因分布统计。 */
    private TaintBindingCause bindingFailCause = TaintBindingCause.NONE;

    /**
     * 添加节点
     * @param node 节点
     */
    public void addNode(CPGNode node) {
        nodes.add(node);
    }
    
    /**
     * 添加边
     * @param edge 边
     */
    public void addEdge(CPGEdge edge) {
        edges.add(edge);
    }
    
    /**
     * 根据ID查找节点
     * @param id 节点ID
     * @return 节点
     */
    public CPGNode findNodeById(String id) {
        for (CPGNode node : nodes) {
            if (node.getId().equals(id)) {
                return node;
            }
        }
        return null;
    }
    
    /**
     * 获取节点数量
     * @return 节点数量
     */
    public int getNodeCount() {
        return nodes.size();
    }
    
    /**
     * 获取边数量
     * @return 边数量
     */
    public int getEdgeCount() {
        return edges.size();
    }
    
    /**
     * 清空图
     */
    public void clear() {
        nodes.clear();
        edges.clear();
    }
}
