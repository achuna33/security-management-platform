package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.patrol.PatrolConclusionWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * 巡检结论存量归位迁移（TODO-226 / W0-2）：把巡检轨道曾写入 vulnerabilities.ai_audit_conclusion
 * 的非规范串归位为白名单规范值「存在漏洞！」。读侧结论归一只认 ≤24 字的「存在漏洞！」前缀；
 * 深审曾把根因/触发参数/PoC 拼进结论列（400–500 字），读侧判为非终局并归并成「需要人工复核」
 * ——证据最充分的深审确认行反而在列表上显示为待复核。写入侧已由
 * {@link PatrolConclusionWriter} 收口，本迁移处理存量。
 *
 * <p>范围与无损保证：只碰巡检轨道写入的三种已知串，按串识别而不按 discovery_source——
 * 巡检行经跨流归并（CrossStreamMergeService）会被改标 HYBRID 并挂上扫描任务，结论与指纹
 * 仍是巡检写的。
 * ① 一审「存在漏洞（入口巡检 Agent 确认）」与范围审计「存在漏洞（scope 审计 Agent 确认）」：
 *   直接置规范值（来源可辨性由 discovery_source / rule_code 承担）；
 * ② 深审「存在漏洞（深审确认：未授权可绕过）——…」：结论列的细节以【深审确认】段落
 *   无损并入 description 后再置规范值；description 已带深审细节（含「触发参数:」行）的只置
 *   规范值；放不下的行保持原样（结构化结果另存 entry_patrol_results.deep_result_json）。
 * 幂等：归位后的规范值不再命中，重启只处理新增的遗留行。</p>
 *
 * <p>回滚口径（如需）：深审行的原结论 = 固定前缀 + description 中【深审确认】段落文本。</p>
 *
 * <p>与 {@link EntryPatrolFlagInheritMigration} 同模式：ApplicationRunner + 原生 JDBC，
 * 失败只告警不阻断启动。</p>
 */
@Component
@Order(1)
public class PatrolConclusionCanonicalMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(PatrolConclusionCanonicalMigration.class);

    private static final String CANONICAL = AiAuditAnswerParser.CONCLUSION_VULNERABLE;

    /** 深审旧结论的固定前缀（{@code EntryPatrolDeepAuditService.escalate} 修复前的写法）。 */
    static final String DEEP_CONCLUSION_PREFIX = "存在漏洞（深审确认：未授权可绕过）——";
    /** 一审巡检 / 范围审计修复前的确认串。 */
    private static final String[] SHORT_CONFIRMATIONS = {
            "存在漏洞（入口巡检 Agent 确认）", "存在漏洞（scope 审计 Agent 确认）"};

    /** 预筛模式：三种已知串都以全角左括号紧跟「存在漏洞」（规范值带的是「！」，不会命中）。 */
    private static final String KNOWN_PHRASE_LIKE = "存在漏洞（%";

    private final DataSource dataSource;

    public PatrolConclusionCanonicalMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            int repaired = repair(conn);
            if (repaired > 0) {
                log.info("巡检结论已归位为规范值（存量修复，幂等）={} 行", repaired);
            }
        } catch (Exception e) {
            log.warn("patrol conclusion canonical migration skipped or failed: {}", e.getMessage());
        }
    }

    /** 归位并返回修复行数；只碰三种已知巡检串（按串识别，不看来源标签），其余一律不动。 */
    int repair(Connection conn) throws SQLException {
        List<Candidate> candidates = new ArrayList<Candidate>();
        String select = "SELECT id, description, ai_audit_conclusion FROM vulnerabilities "
                + "WHERE ai_audit_conclusion LIKE ?";
        int oversized = 0;
        try (PreparedStatement ps = conn.prepareStatement(select)) {
            ps.setString(1, KNOWN_PHRASE_LIKE);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String value = rs.getString(3) == null ? "" : rs.getString(3).trim();
                    if (!isKnownPatrolPhrase(value)) {
                        continue;
                    }
                    Candidate candidate = toCandidate(rs.getLong(1), rs.getString(2), value);
                    if (candidate == null) {
                        oversized++;
                        continue;
                    }
                    candidates.add(candidate);
                }
            }
        }
        if (oversized > 0) {
            log.warn("巡检结论归位跳过 {} 行：description 放不下深审细节，保持原样（细节见 entry_patrol_results.deep_result_json）",
                    oversized);
        }
        if (candidates.isEmpty()) {
            return 0;
        }
        String moveSql = "UPDATE vulnerabilities SET description = ?, ai_audit_conclusion = ? WHERE id = ?";
        String canonicalSql = "UPDATE vulnerabilities SET ai_audit_conclusion = ? WHERE id = ?";
        int repaired = 0;
        try (PreparedStatement move = conn.prepareStatement(moveSql);
             PreparedStatement canonical = conn.prepareStatement(canonicalSql)) {
            int moveCount = 0;
            int canonicalCount = 0;
            for (Candidate candidate : candidates) {
                if (candidate.mergedDescription != null) {
                    move.setString(1, candidate.mergedDescription);
                    move.setString(2, CANONICAL);
                    move.setLong(3, candidate.id);
                    move.addBatch();
                    moveCount++;
                } else {
                    canonical.setString(1, CANONICAL);
                    canonical.setLong(2, candidate.id);
                    canonical.addBatch();
                    canonicalCount++;
                }
            }
            if (moveCount > 0) {
                repaired += sum(move.executeBatch());
            }
            if (canonicalCount > 0) {
                repaired += sum(canonical.executeBatch());
            }
        }
        return repaired;
    }

    /** 待归位行；mergedDescription 为 null 表示只置结论（短串，或 description 已带深审细节）。 */
    private static final class Candidate {
        private final long id;
        private final String mergedDescription;

        private Candidate(long id, String mergedDescription) {
            this.id = id;
            this.mergedDescription = mergedDescription;
        }
    }

    private static boolean isKnownPatrolPhrase(String value) {
        for (String shortConfirmation : SHORT_CONFIRMATIONS) {
            if (shortConfirmation.equals(value)) {
                return true;
            }
        }
        return value.startsWith(DEEP_CONCLUSION_PREFIX);
    }

    /** 放不下的深审行返回 null（保持原样）。 */
    private static Candidate toCandidate(long id, String description, String value) {
        boolean deep = value.startsWith(DEEP_CONCLUSION_PREFIX);
        if (!deep || (description != null
                && description.contains(PatrolConclusionWriter.DEEP_DETAIL_MARKER))) {
            return new Candidate(id, null);
        }
        String merged = PatrolConclusionWriter.mergeDescription(description,
                PatrolConclusionWriter.DEEP_BLOCK_MARKER + value.substring(DEEP_CONCLUSION_PREFIX.length()));
        if (merged.equals(description)) {
            return null;
        }
        return new Candidate(id, merged);
    }

    private static int sum(int[] counts) {
        int total = 0;
        for (int count : counts) {
            // Statement.SUCCESS_NO_INFO（-2）：驱动未返回行数，按 1 行计
            total += count >= 0 ? count : 1;
        }
        return total;
    }
}
