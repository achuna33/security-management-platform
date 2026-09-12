package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * PHP SAST 误报基线（suppress/baseline，M4）：用户可忽略误报并保留原因；
 * 复扫时命中基线（ruleCode|file|line 稳定指纹）的 finding 在落库前被过滤。
 *
 * <p>存储 {@code php_suppressed_findings}（建表幂等，MySQL/H2-MySQL 模式兼容）；
 * 撤销（revoked）后同指纹恢复报警。与平台漏洞状态 {@code false_positive} 互补：
 * 状态位表达"人工判定"，基线表达"复扫不再重复报"。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpFindingBaselineService {

    private final JdbcTemplate jdbcTemplate;

    @PostConstruct
    void ensureSchema() {
        jdbcTemplate.execute("create table if not exists php_suppressed_findings ("
                + "id bigint auto_increment primary key, "
                + "project_id bigint not null, "
                + "fingerprint varchar(512) not null, "
                + "rule_code varchar(128) not null, "
                + "file varchar(512) not null, "
                + "line int, "
                + "reason varchar(1000) not null, "
                + "suppressed_by varchar(128), "
                + "suppressed_at timestamp not null default current_timestamp, "
                + "revoked boolean not null default false, "
                + "unique key uk_php_suppression (project_id, fingerprint))");
    }

    /** 基线指纹：与 worker findings dedup 同键口径。 */
    public static String fingerprintOf(String ruleCode, String file, Integer line) {
        return defaultText(ruleCode, "-") + "|" + defaultText(file, "-") + "|"
                + (line != null ? String.valueOf(line) : "-");
    }

    public enum SuppressOutcome { CREATED, UPDATED }

    /** 建立或更新基线（同项目同指纹幂等：更新原因并复活撤销记录）。 */
    public SuppressOutcome suppress(Long projectId, String ruleCode, String file, Integer line,
                                    String reason, String operator) {
        if (projectId == null) {
            throw new IllegalArgumentException("projectId 必填");
        }
        if (!StringUtils.hasText(reason)) {
            throw new IllegalArgumentException("忽略误报必须保留原因（reason 必填）");
        }
        ensureSchema();
        String fingerprint = fingerprintOf(ruleCode, file, line);
        List<Map<String, Object>> existing = jdbcTemplate.queryForList(
                "select id, revoked from php_suppressed_findings "
                        + "where project_id = ? and fingerprint = ?",
                projectId, fingerprint);
        Timestamp now = new Timestamp(System.currentTimeMillis());
        if (existing.isEmpty()) {
            jdbcTemplate.update("insert into php_suppressed_findings "
                            + "(project_id, fingerprint, rule_code, file, line, reason, suppressed_by, suppressed_at, revoked) "
                            + "values (?, ?, ?, ?, ?, ?, ?, ?, false)",
                    projectId, fingerprint, defaultText(ruleCode, "-"), defaultText(file, "-"),
                    line, reason.trim(), StringUtils.hasText(operator) ? operator.trim() : null, now);
            log.info("[PHP_SAST] 误报基线建立 projectId={} fingerprint={} reason={}",
                    projectId, fingerprint, reason.trim());
            return SuppressOutcome.CREATED;
        }
        Number id = (Number) existing.get(0).get("id");
        jdbcTemplate.update("update php_suppressed_findings "
                        + "set reason = ?, suppressed_by = ?, suppressed_at = ?, revoked = false "
                        + "where id = ?",
                reason.trim(), StringUtils.hasText(operator) ? operator.trim() : null, now, id);
        return SuppressOutcome.UPDATED;
    }

    /** 撤销基线（恢复报警）。未知 id 返回 false。 */
    public boolean revoke(Long id) {
        if (id == null) {
            return false;
        }
        return jdbcTemplate.update("update php_suppressed_findings set revoked = true "
                + "where id = ? and revoked = false", id) > 0;
    }

    /** 当前生效的基线指纹集合。 */
    public Set<String> activeFingerprints(Long projectId) {
        Set<String> fingerprints = new HashSet<String>();
        if (projectId == null) {
            return fingerprints;
        }
        ensureSchema();
        for (Map<String, Object> row : jdbcTemplate.queryForList(
                "select fingerprint from php_suppressed_findings where project_id = ? and revoked = false",
                projectId)) {
            fingerprints.add(String.valueOf(row.get("fingerprint")));
        }
        return fingerprints;
    }

    /** 基线清单（REST/报告侧消费）。 */
    public List<Map<String, Object>> listActive(Long projectId) {
        if (projectId == null) {
            return new ArrayList<Map<String, Object>>();
        }
        ensureSchema();
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "select id, project_id, fingerprint, rule_code, file, line, reason, suppressed_by, suppressed_at "
                        + "from php_suppressed_findings where project_id = ? and revoked = false "
                        + "order by suppressed_at desc, id desc",
                projectId);
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> row : rows) {
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("id", row.get("id"));
            item.put("projectId", row.get("project_id"));
            item.put("fingerprint", row.get("fingerprint"));
            item.put("ruleCode", row.get("rule_code"));
            item.put("file", row.get("file"));
            item.put("line", row.get("line"));
            item.put("reason", row.get("reason"));
            item.put("suppressedBy", row.get("suppressed_by"));
            Object at = row.get("suppressed_at");
            item.put("suppressedAt", at instanceof Timestamp ? new Date(((Timestamp) at).getTime()) : at);
            items.add(item);
        }
        return items;
    }

    /**
     * 复扫基线过滤：命中指纹的 finding 不进入落库/报告链路。
     *
     * @return 过滤结果（保留集 + 被抑制数）
     */
    public BaselineFilterResult filterFindings(Long projectId, List<UnifiedFinding> findings) {
        if (projectId == null || findings == null || findings.isEmpty()) {
            return new BaselineFilterResult(findings == null
                    ? new ArrayList<UnifiedFinding>() : findings, 0);
        }
        Set<String> active = activeFingerprints(projectId);
        if (active.isEmpty()) {
            return new BaselineFilterResult(findings, 0);
        }
        List<UnifiedFinding> kept = new ArrayList<UnifiedFinding>();
        int suppressed = 0;
        for (UnifiedFinding finding : findings) {
            String fingerprint = fingerprintOf(finding.getRuleCode(), finding.getFile(), finding.getLine());
            if (active.contains(fingerprint)) {
                suppressed++;
                log.info("[PHP_SAST] 命中误报基线，跳过落库 projectId={} fingerprint={}",
                        projectId, fingerprint);
            } else {
                kept.add(finding);
            }
        }
        return new BaselineFilterResult(kept, suppressed);
    }

    /** 过滤结果：保留集与被抑制计数。 */
    public static final class BaselineFilterResult {
        private final List<UnifiedFinding> kept;
        private final int suppressedCount;

        public BaselineFilterResult(List<UnifiedFinding> kept, int suppressedCount) {
            this.kept = kept;
            this.suppressedCount = suppressedCount;
        }

        public List<UnifiedFinding> getKept() {
            return kept;
        }

        public int getSuppressedCount() {
            return suppressedCount;
        }
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
