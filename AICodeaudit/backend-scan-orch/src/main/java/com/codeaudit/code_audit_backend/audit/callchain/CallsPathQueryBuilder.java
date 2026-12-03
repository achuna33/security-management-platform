package com.codeaudit.code_audit_backend.audit.callchain;

import java.util.Map;

/**
 * Neo4j {@code CALLS*} 路径查询的统一构建器（断链架构重构 Phase 3）。
 *
 * <p>此前 SastCallChainQueryService、SastChainDiagnosticsService、IncrementalImpactService
 * 各自手写 CALLS 查询，limit/深度/可见性谓词/方向口径独立演化并已 drift（诊断服务停在
 * 超时易发的正向展开，与真实扫描的反向锚定改写失配约一个半月）。本类把这些查询文本与
 * 谓词片段收敛为唯一出处：
 * <ul>
 *     <li>真实扫描用：sink 锚定分页 / sink 计数 / 反向锚定路径枚举（TODO-084 治超时方向）、
 *         mapper 上游调用图（sink 选择器锚定）。</li>
 *     <li>诊断用：与真实扫描同源的反向锚定 count/sample（诊断口径自此跟随真实扫描演进）。</li>
 *     <li>共享谓词：节点可见性（projectId + pendingGraphBuildNew + 非 synthetic）、路径可见性
 *         （all(node …) AND all(rel …)）——IncrementalImpactService 的影响面查询同源复用。</li>
 * </ul>
 * 变更查询语义（方向/谓词/截断哨兵）必须改这里，而不是在各调用点各补一份。
 */
public final class CallsPathQueryBuilder {

    /** 合成节点标记的属性名：Cypher 可见性谓词与 {@link #isSyntheticNode} 共用。 */
    private static final String SYNTHETIC_PROPERTY = "synthetic";

    private CallsPathQueryBuilder() {
    }

    // ---- 共享谓词片段 ----

    /**
     * 单节点可见性：projectId 归属 + 非 pending 构建中（staging 不可见）+ 非框架模型合成节点。
     */
    public static String nodeVisiblePredicate(String var) {
        return nodeVisible(var);
    }

    /**
     * 路径可见性：路径上全部节点与全部 CALLS 边都归属本项目且非 pending，且不含合成节点。
     */
    public static String pathVisibilityPredicate() {
        return "all(node IN nodes(path) WHERE " + nodeVisible("node") + ") "
                + "AND all(rel IN relationships(path) "
                + "WHERE coalesce(rel.pendingGraphBuildNew, false) = false)";
    }

    /**
     * 路径可见性（自定义别名，供影响面查询等以 pathNode 命名的变体复用同一文本）。
     */
    public static String pathVisibilityPredicate(String nodeAlias, String relAlias, String pathExpr) {
        return "all(" + nodeAlias + " IN nodes(" + pathExpr + ") WHERE " + nodeVisible(nodeAlias) + ") "
                + "AND all(" + relAlias + " IN relationships(" + pathExpr + ") "
                + "WHERE coalesce(" + relAlias + ".pendingGraphBuildNew, false) = false)";
    }

    /**
     * 节点对链查询不可见的第三种情形：框架模型合成入口节点（{@code FrameworkModelGraphWriter}
     * 写入，{@code synthetic = true}，标识形如 {@code framework:<modelId>:<entryId>}）。
     * 它不是可分析的类方法，只会挂在真实入口上方多出一跳：sink 反锚定枚举后"保留最深链"去重
     * 会把真实入口链当成它的后缀丢掉，污点引擎又不认这种标识，整条候选按 NODE_ID_INVALID 中断
     * （2026-11-27 靶场项目 239 漏报复盘）。单节点谓词与路径谓词共用本段文本。
     */
    private static String nodeVisible(String var) {
        return var + ".projectId = $projectId "
                + "AND coalesce(" + var + ".pendingGraphBuildNew, false) = false "
                + "AND coalesce(" + var + "." + SYNTHETIC_PROPERTY + ", false) = false";
    }

    /**
     * 节点可见性的 Java 侧同义判定，供行数据绕过 Cypher 的地方使用（污点引擎组装链、落库侧组装路径）：
     * 合成节点要从链上剥离，链首与查表键都落在真实入口上。两侧必须同源，否则引擎按真实入口记录的
     * vulnKey 与落库侧按行首节点查表的键对不上。
     *
     * @param properties 节点属性表（行结构里节点 Map 的 {@code properties}），可为 null
     */
    public static boolean isSyntheticNode(Map<?, ?> properties) {
        if (properties == null || properties.isEmpty()) {
            return false;
        }
        Object marker = properties.get(SYNTHETIC_PROPERTY);
        if (marker instanceof Boolean) {
            return (Boolean) marker;
        }
        return marker != null && Boolean.parseBoolean(String.valueOf(marker));
    }

    // ---- sink 锚定（真实扫描：SastCallChainQueryService） ----

    /**
     * sink key 分页：按 logicalId/id 排序取一页 sink key（SKIP/LIMIT 参数：sinkSkip/sinkPageSize）。
     */
    public static String sinkKeyPageQuery() {
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "RETURN coalesce(sink.logicalId, sink.id) AS sinkKey "
                + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                + "SKIP $sinkSkip LIMIT $sinkPageSize";
    }

    /** sink 计数（列名由调用方给定，保持各调用点既有读取口径）。 */
    public static String sinkCountQuery(String countAlias) {
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "RETURN count(sink) AS " + countAlias;
    }

    /**
     * 反向锚定路径枚举（真实扫描主路径）：从已锚定的 sink key 小集合反向展开，
     * 避免正向 root 侧全图可变长组合爆炸（TODO-084）；reverse(nodes(path)) 恢复
     * root→sink 语义序，pathLines 与 reverse 后节点序对齐（TODO-085/125）。
     */
    public static String reversePathsFromSinkKeys(int maxDepth) {
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) IN $sinkKeys "
                // 反向模式：计划器从已锚定的 sink 小集合反向展开，避免 root 侧全图可变长组合爆炸
                + "MATCH path = (sink)<-[:CALLS*0.." + maxDepth + "]-(root:Method) "
                + "WHERE " + nodeVisiblePredicate("root") + " "
                + "AND " + pathVisibilityPredicate() + " "
                // 反向遍历的 nodes(path) 是 sink→root 序，reverse 恢复调用链 root→sink 语义序；
                // pathLines 与 reverse 后节点序对齐：第 j 条边即「节点 j 调用节点 j+1」的 CALLS 边
                + "WITH reverse(nodes(path)) AS pathNodes, "
                + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                + "ORDER BY size(pathNodes) DESC, "
                + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                + "RETURN pathNodes, pathLines LIMIT $queryLimit";
    }

    /**
     * mapper 上游调用图：sink 由精确 id/逻辑键或正则选择器锚定后反向展开（*1..depth，
     * 排除 sink 自身零跳）。
     */
    public static String reversePathsFromSinkSelector(int maxDepth, boolean exactMethodId) {
        String selectorCypher = exactMethodId
                ? "AND (sink.id = $sinkSelector OR sink.logicalId = $sinkSelector) "
                : "AND coalesce(sink.logicalId, sink.id) =~ $sinkSelector ";
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + selectorCypher
                + "WITH sink "
                + "ORDER BY coalesce(sink.logicalId, sink.id), sink.id "
                + "LIMIT $sinkScanLimit "
                // 反向模式：同上，从 sink 侧锚定反向展开（治超时组合爆炸）
                + "MATCH path = (sink)<-[:CALLS*1.." + Math.max(1, maxDepth) + "]-(root:Method) "
                + "WHERE " + nodeVisiblePredicate("root") + " "
                + "AND " + pathVisibilityPredicate() + " "
                // 反向遍历的 nodes(path) 是 sink→root 序，reverse 恢复调用链 root→sink 语义序
                + "WITH sink, reverse(nodes(path)) AS pathNodes, "
                + "[r IN reverse(relationships(path)) | r.line] AS pathLines "
                + "ORDER BY coalesce(sink.logicalId, sink.id), size(pathNodes) DESC, "
                + "[node IN pathNodes | coalesce(node.logicalId, node.id)] "
                + "RETURN sink, pathNodes, pathLines LIMIT $queryLimit";
    }

    // ---- 诊断（与真实扫描同源的反锚定口径） ----

    /**
     * 诊断 count：首个 sink 页内的反向锚定路径计数（此前为正向展开形态，
     * 与真实扫描的反向锚定失配且是超时易发方向；Phase 3 起与真实查询同源）。
     */
    public static String reversePathCountOverFirstSinkPage(int maxDepth) {
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "WITH sink ORDER BY coalesce(sink.logicalId, sink.id), sink.id LIMIT $sinkScanLimit "
                + "MATCH path = (sink)<-[:CALLS*1.." + maxDepth + "]-(root:Method) "
                + "WHERE " + nodeVisiblePredicate("root") + " "
                + "AND " + pathVisibilityPredicate() + " "
                + "RETURN count(path) AS cnt";
    }

    /**
     * 诊断 sample：首个 sink 页内的反向锚定路径抽样（LIMIT $limit，计数语义与
     * {@link #reversePathCountOverFirstSinkPage} 一致）。
     */
    public static String reversePathSampleOverFirstSinkPage(int maxDepth) {
        return "MATCH (sink:Method) "
                + "WHERE " + nodeVisiblePredicate("sink") + " "
                + "AND coalesce(sink.logicalId, sink.id) =~ $sinkPattern "
                + "WITH sink ORDER BY coalesce(sink.logicalId, sink.id), sink.id LIMIT $sinkScanLimit "
                + "MATCH path = (sink)<-[:CALLS*1.." + maxDepth + "]-(root:Method) "
                + "WHERE " + nodeVisiblePredicate("root") + " "
                + "AND " + pathVisibilityPredicate() + " "
                + "RETURN path LIMIT $limit";
    }
}
