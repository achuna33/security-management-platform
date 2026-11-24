package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.extern.slf4j.Slf4j;

/**
 * 巡检轨道 AI 结论回写的唯一入口（TODO-226 / INV-P2）：结论列只写白名单规范值
 * {@link AiAuditAnswerParser#CONCLUSION_VULNERABLE}，论证细节一律进 description。
 *
 * <p>读侧结论归一只认 ≤24 字的「存在漏洞！」前缀（2026-10 终局解析统一）。此前深审把
 * 根因、触发参数、PoC 拼进结论列（400–500 字），读侧判为非终局并归并成「需要人工复核」
 * ——证据最充分的深审确认行反而在列表上显示为待复核。一审主行 / 关联层行 / 情报 pass
 * 与深审的新建 / 覆写两条分支全部经本类写入，读侧不动。</p>
 */
@Slf4j
public final class PatrolConclusionWriter {

    /** description 中深审段落的起始标记；已有段落时从标记处整段替换，重跑不重复追加。 */
    public static final String DEEP_BLOCK_MARKER = "【深审确认】";

    /** description 里「触发参数」行的标签——description 含它即视为已带深审细节。 */
    public static final String DEEP_DETAIL_MARKER = "触发参数:";

    /** description 列为 TEXT（65535 字节，CJK 约 3 字节/字）；放不下则不并入深审段落。 */
    private static final int DESCRIPTION_MAX_CHARS = 20000;

    private PatrolConclusionWriter() {
    }

    /** 一审 confirmed：结论置规范值，其余字段不动。 */
    static void markConfirmed(VulnerabilityRepository repository, Long vulnerabilityId) {
        apply(repository, vulnerabilityId, "一审结论回写", null);
    }

    /**
     * 深审 BYPASS_CONFIRMED 覆写既有行：结论置规范值；根因 / 触发参数 / PoC 以独立段落并入
     * description（一审论证保留在前，已有深审段落时整段替换）。回写失败只告警不阻断。
     */
    static void markDeepConfirmed(VulnerabilityRepository repository, Long vulnerabilityId,
                                  String rootCause, String triggerBrief, String pocRequest) {
        apply(repository, vulnerabilityId, "深审结论回写",
                DEEP_BLOCK_MARKER + nullToEmpty(rootCause) + "\n触发参数: " + nullToEmpty(triggerBrief)
                        + "\nPoC: " + nullToEmpty(pocRequest));
    }

    private static void apply(VulnerabilityRepository repository, Long vulnerabilityId,
                              String action, String deepBlock) {
        if (vulnerabilityId == null) {
            return;
        }
        try {
            repository.findById(vulnerabilityId).ifPresent(v -> {
                v.setAiAuditConclusion(AiAuditAnswerParser.CONCLUSION_VULNERABLE);
                if (deepBlock != null) {
                    v.setDescription(mergeDescription(v.getDescription(), deepBlock));
                }
                repository.save(v);
            });
        } catch (Exception e) {
            log.warn("[EntryPatrol] {}失败 vulnerabilityId={} reason={}",
                    action, vulnerabilityId, e.getMessage());
        }
    }

    /**
     * 深审段落并入 description：标记之前的一审论证保留，标记起（含）的旧深审段落整段替换；
     * 合并后超长则原样返回（深审结构化结果另存 entry_patrol_results.deep_result_json，不丢）。
     * 存量迁移 {@code PatrolConclusionCanonicalMigration} 复用同一合并口径。
     */
    public static String mergeDescription(String description, String deepBlock) {
        String original = description == null ? "" : description;
        int markerAt = original.indexOf(DEEP_BLOCK_MARKER);
        String base = markerAt >= 0 ? original.substring(0, markerAt) : original;
        String trimmedBase = base.trim();
        String merged = (trimmedBase.isEmpty() ? "" : trimmedBase + "\n\n") + deepBlock;
        if (merged.length() > DESCRIPTION_MAX_CHARS) {
            return description;
        }
        return merged;
    }

    private static String nullToEmpty(String text) {
        return text == null ? "" : text.trim();
    }
}
