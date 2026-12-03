package com.codeaudit.code_audit_backend.finding;

import lombok.Getter;

/**
 * 一条台账对应的快照行事实（结果体验重做）：代表行是哪一条、引擎给了什么判定、台账下有几条快照行、
 * 是否「需 LLM 鉴别的 SAST 候选」。台账轻量行增强与「下一步」服务端判定共用，口径只有这一份。
 *
 * <p>取不到的字段为 null——台账实体不存漏洞类型与引擎判定，没有快照行的台账（已清理的历史发现、
 * 巡检行）就是没有，不伪造默认值。</p>
 */
@Getter
public final class FindingSnapshotFacts {

    private final Long findingId;
    /** 代表快照行 id（最新任务的一行；同任务取 id 最小）；没有快照行为 null。 */
    private final Long snapshotId;
    /** 漏洞类型码（代表行 type）。 */
    private final String vulnType;
    /** 引擎判定原值（代表行 proof_status）；无证据为 null。 */
    private final String engineVerdict;
    /** 旧数据的 hit 布尔（代表行）；无证据为 null。 */
    private final Boolean hit;
    private final Double confidenceScore;
    private final String diffStatus;
    /** 该台账下的快照行数；没有快照行为 null。 */
    private final Integer chainCount;
    /** 任一条链路行命中「需 LLM 鉴别」即算（与发现看板的甄别口径同源）。 */
    private final boolean requiresLlmScreening;

    public FindingSnapshotFacts(Long findingId,
                                Long snapshotId,
                                String vulnType,
                                String engineVerdict,
                                Boolean hit,
                                Double confidenceScore,
                                String diffStatus,
                                Integer chainCount,
                                boolean requiresLlmScreening) {
        this.findingId = findingId;
        this.snapshotId = snapshotId;
        this.vulnType = vulnType;
        this.engineVerdict = engineVerdict;
        this.hit = hit;
        this.confidenceScore = confidenceScore;
        this.diffStatus = diffStatus;
        this.chainCount = chainCount;
        this.requiresLlmScreening = requiresLlmScreening;
    }
}
