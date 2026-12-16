package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;

/**
 * 单条调用链的污点传播轨迹，供 {@link TaintConfidencePolicy} 聚合计算漏洞可信度。
 *
 * <p>一条链 = Neo4j 调用图给出的一条方法跳转序列（hop 数 = 节点数 − 1）；
 * 引擎在 trackSingleResult 过程中逐跳填充、结束时产出。</p>
 */
public final class ChainTrace {

    private final Long ruleId;
    private final String findingKey;
    private final int totalHops;

    private int propagatedHops;
    private Integer brokenHopIndex;
    private boolean fullyPropagated;
    private boolean sinkConfirmed;
    private boolean entryAssumed;
    private String sourceKind;
    /** TODO-138：链首 Web 源细档类别（SourceType 名称）。 */
    private java.util.List<String> sourceCategories = java.util.Collections.emptyList();
    /** 全链源 API 证据并集（逐跳累计，见 addSourceApiEvidence）。 */
    private java.util.Set<String> sourceApiEvidence = java.util.Collections.emptySet();
    private FindingVerdict verdict = FindingVerdict.INCONCLUSIVE;
    /** Phase A：逐跳绑定失败原因（去重，按发生顺序）。 */
    private final java.util.List<String> bindingCauses = new java.util.ArrayList<String>();
    /** 链节点（方法条目序列，即 stainClassTrack），作为路径身份供逐路径展示与前端 callGraph 路径匹配。 */
    private java.util.List<String> chainNodes = java.util.Collections.emptyList();

    public ChainTrace(Long ruleId, String findingKey, int totalHops) {
        this.ruleId = ruleId;
        this.findingKey = findingKey;
        this.totalHops = Math.max(0, totalHops);
    }

    public void setChainNodes(java.util.List<String> chainNodes) {
        this.chainNodes = chainNodes == null
                ? java.util.Collections.<String>emptyList()
                : java.util.Collections.unmodifiableList(new java.util.ArrayList<String>(chainNodes));
    }

    public java.util.List<String> getChainNodes() {
        return chainNodes;
    }

    /** 当前跳污点传播成功（isContinue=true）后调用。 */
    public void markHopPropagated() {
        propagatedHops++;
    }

    /** 链在第 hopIndex 跳中断（污点未流入下一跳或缺类源）。 */
    public void markBroken(int hopIndex) {
        this.brokenHopIndex = Integer.valueOf(Math.max(0, hopIndex));
    }

    /** Phase A：记录一跳的绑定失败原因（NONE 不记，去重）。 */
    public void recordBindingCause(String cause) {
        if (cause == null || cause.isEmpty() || "NONE".equals(cause)) {
            return;
        }
        if (!bindingCauses.contains(cause)) {
            bindingCauses.add(cause);
        }
    }

    public java.util.List<String> getBindingCauses() {
        return java.util.Collections.unmodifiableList(bindingCauses);
    }

    public Long getRuleId() {
        return ruleId;
    }

    public String getFindingKey() {
        return findingKey;
    }

    public int getTotalHops() {
        return totalHops;
    }

    public int getPropagatedHops() {
        return propagatedHops;
    }

    public Integer getBrokenHopIndex() {
        return brokenHopIndex;
    }

    /** 污点沿全部跳传播到链尾（Sink 方法），即“链路污染完成”。 */
    public boolean isFullyPropagated() {
        return fullyPropagated;
    }

    public void setFullyPropagated(boolean fullyPropagated) {
        this.fullyPropagated = fullyPropagated;
    }

    /** 链尾确认命中（污染参数进入 Sink 危险参数位），触发可信度 100%。 */
    public boolean isSinkConfirmed() {
        return sinkConfirmed;
    }

    public void setSinkConfirmed(boolean sinkConfirmed) {
        this.sinkConfirmed = sinkConfirmed;
    }

    /** 链首入口未识别到真实 Web 源（ASSUMED 全参回退）。 */
    public boolean isEntryAssumed() {
        return entryAssumed;
    }

    public void setEntryAssumed(boolean entryAssumed) {
        this.entryAssumed = entryAssumed;
    }

    /** 链首入口分类（SourceClassifier.SourceKind 名称，可空；空时按 entryAssumed 两档口径）。 */
    public String getSourceKind() {
        return sourceKind;
    }

    public void setSourceKind(String sourceKind) {
        this.sourceKind = sourceKind;
    }

    /**
     * TODO-138：链首 Web 输入源细档类别（TaintSource.SourceType 名称，如 HTTP_HEADER/COOKIE）。
     * 空列表表示未识别到带细档的 Web 源；null 容错为空。
     */
    public java.util.List<String> getSourceCategories() {
        return sourceCategories;
    }

    public void setSourceCategories(java.util.List<String> sourceCategories) {
        this.sourceCategories = sourceCategories == null
                ? java.util.Collections.<String>emptyList()
                : java.util.Collections.unmodifiableList(new java.util.ArrayList<String>(sourceCategories));
    }

    /**
     * 全链源 API 证据并集（@RequestParam / getHeader / ZipEntry.getName …，逐跳累计）：
     * sourceRequired 规则（如 Zip Slip）落库前按规则 sourcePattern 匹配——
     * 规则声明的源语义（sourcePattern）在链上没有任何源 API 命中时不落漏洞行。
     */
    public java.util.Set<String> getSourceApiEvidence() {
        return sourceApiEvidence;
    }

    public void addSourceApiEvidence(java.util.Set<String> hopEvidence) {
        if (hopEvidence == null || hopEvidence.isEmpty()) {
            return;
        }
        if (sourceApiEvidence.isEmpty()) {
            sourceApiEvidence = new java.util.LinkedHashSet<String>();
        }
        sourceApiEvidence.addAll(hopEvidence);
    }

    public FindingVerdict getVerdict() {
        return verdict;
    }

    public void setVerdict(FindingVerdict verdict) {
        this.verdict = verdict != null ? verdict : FindingVerdict.INCONCLUSIVE;
    }
}
