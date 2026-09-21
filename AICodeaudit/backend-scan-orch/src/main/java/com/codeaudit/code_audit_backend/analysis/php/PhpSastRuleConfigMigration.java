package com.codeaudit.code_audit_backend.analysis.php;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * PHP P0/P1 规则种子入库（M1.5：废除合成负数规则 ID 的配套）。
 *
 * <p>幂等：以 rule_name 为主键判重；ruleName 即 worker findings 的 ruleCode，
 * 规则管理页启停/调级因此对 PHP 生效（docs/php-commercial-grade-sast-execution-guide.md §9.1/§10.1）。
 * 表结构沿用 sast_rules schema v2，不新增列。
 *
 * <p>rule_type 落漏洞类型码（与 Java SimpleAuditEngine 字典对齐，如 SQL_INJECTION /
 * UNSAFE_DESERIALIZATION），并对早期只写引擎种类（TAINT/PATTERN）或 PHP 历史别名
 * （PATH_TRAVERSAL_READ 等）的存量行做幂等回填，使规则台账可按漏洞类型筛选归类。
 */
@Component
@Slf4j
public class PhpSastRuleConfigMigration implements ApplicationRunner {

    /**
     * 规则五元组：ruleName(=ruleCode) / severity / 引擎种类(TAINT|PATTERN) /
     * 漏洞类型码（与 worker TaintRules/TaintEngine findings 的 type 同源） / Sink 摘要（pattern 列非空约束）。
     */
    /** 规则五元组（三期 M-Q0 起对规则包导出开放只读访问）。 */
    public static final List<String[]> PHP_RULES = Arrays.asList(
            new String[]{"php-sql-injection-raw-query", "high", "TAINT", "SQL_INJECTION",
                    "mysqli_query|PDO::query|PDO::exec|DB::select|DB::raw|whereRaw|selectRaw|Db::query|Db::execute"},
            new String[]{"php-command-injection", "critical", "TAINT", "COMMAND_INJECTION",
                    "system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|反引号执行"},
            new String[]{"php-code-execution", "critical", "TAINT", "CODE_EXECUTION",
                    "eval|assert(字符串形态)|preg_replace /e|create_function(PHP<=7)"},
            new String[]{"php-file-inclusion", "high", "TAINT", "FILE_INCLUSION", "include|require 变量路径"},
            new String[]{"php-unserialize-tainted", "critical", "TAINT", "UNSAFE_DESERIALIZATION", "unserialize 参数可控"},
            new String[]{"php-xss-raw-output", "medium", "TAINT", "XSS",
                    "echo/print(限业务目录，排除 Blade 编译视图)|Blade {!! !!}"},
            new String[]{"php-path-traversal-read", "high", "TAINT", "PATH_TRAVERSAL",
                    "file_get_contents|fopen|readfile 变量路径"},
            new String[]{"php-path-traversal-write", "high", "TAINT", "ARBITRARY_FILE_WRITE",
                    "file_put_contents|unlink|move_uploaded_file 变量路径"},
            new String[]{"php-ssrf", "high", "TAINT", "SSRF",
                    "curl_exec|curl_setopt(CURLOPT_URL)|curl_init(可控URL)|fsockopen|Guzzle Client::request|file_get_contents(可控URL)"},
            new String[]{"php-xxe", "high", "TAINT", "XXE", "simplexml_load_string|DOMDocument::loadXML"},
            new String[]{"php-weak-crypto", "medium", "PATTERN", "INSECURE_ENCRYPTION", "md5/sha1 弱哈希|ECB 模式|硬编码密钥因子"},
            new String[]{"php-hardcoded-secret", "medium", "PATTERN", "HARDCODED_CREDENTIALS", "硬编码密钥/凭证 + 熵检测"},
            new String[]{"php-debug-enabled", "medium", "PATTERN", "DEBUG_ENABLED",
                    ".env APP_DEBUG=true（Laravel/ThinkPHP 生产泄露面）"},
            new String[]{"php-thinkphp-invokefunction-rce", "high", "PATTERN", "FRAMEWORK_RCE",
                    "CVE-2018-20062 ThinkPHP 5.x invokefunction 未授权 RCE（SAST 调度器 gadget）"});

    private final DataSource dataSource;

    public PhpSastRuleConfigMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            String schema = conn.getCatalog();
            if (!StringUtils.hasText(schema) || !tableExists(conn)) {
                log.debug("sast_rules 表不存在；跳过 PHP 规则种子");
                return;
            }
            int inserted = seedRules(conn);
            int backfilled = backfillVulnTypes(conn);
            int severityFixed = backfillThinkPhpRceSeverity(conn);
            log.info("[PHP_SAST] 规则种子完成 新增={} ruleType回填={} invokefunction级别回填={} 总量={}",
                    inserted, backfilled, severityFixed, PHP_RULES.size());
        } catch (Exception e) {
            log.warn("PHP sast_rules 种子迁移失败（不阻断启动）: {}", e.getMessage());
        }
    }

    private boolean tableExists(Connection conn) throws SQLException {
        try (ResultSet rs = conn.getMetaData().getTables(null, null, "sast_rules", null)) {
            while (rs.next()) {
                return true;
            }
        }
        try (ResultSet rs = conn.getMetaData().getTables(null, null, "SAST_RULES", null)) {
            while (rs.next()) {
                return true;
            }
        }
        return false;
    }

    private int seedRules(Connection conn) throws SQLException {
        int inserted = 0;
        List<String> existing = existingRuleNames(conn);
        List<String> pending = new ArrayList<String>();
        for (String[] rule : PHP_RULES) {
            if (!existing.contains(rule[0])) {
                pending.add(rule[0]);
                if (insertRule(conn, rule)) {
                    inserted++;
                }
            }
        }
        if (!pending.isEmpty()) {
            log.info("[PHP_SAST] 待补 PHP 规则: {}", pending);
        }
        return inserted;
    }

    /**
     * 存量台账回填：
     * <ul>
     *   <li>早期种子把引擎种类（TAINT/PATTERN）写入 rule_type → 回填为漏洞类型码；</li>
     *   <li>历史 PHP 细粒度别名（如 PATH_TRAVERSAL_READ、DESERIALIZATION）→ 对齐 Java 基准类型码。</li>
     * </ul>
     * 幂等：已是目标类型码的行不再匹配；人工改过的其它值不覆盖。
     */
    private int backfillVulnTypes(Connection conn) {
        int updated = 0;
        // 旧引擎种类 + 已废弃的 PHP 别名（以 Java SimpleAuditEngine 字典为准）
        String sql = "UPDATE sast_rules SET rule_type = ?, update_time = CURRENT_TIMESTAMP "
                + "WHERE rule_name = ? AND language = 'php' AND rule_type IN ("
                + "'TAINT', 'PATTERN', "
                + "'DESERIALIZATION', 'PATH_TRAVERSAL_READ', 'PATH_TRAVERSAL_WRITE', "
                + "'WEAK_CRYPTO', 'HARDCODED_SECRET'"
                + ")";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (String[] rule : PHP_RULES) {
                ps.setString(1, rule[3]);
                ps.setString(2, rule[0]);
                updated += ps.executeUpdate();
            }
        } catch (SQLException e) {
            log.warn("[PHP_SAST] rule_type 漏洞类型回填失败: {}", e.getMessage());
        }
        return updated;
    }

    /** PR3 曾以 medium 入库；SAST 阶段要作为高危缺陷展示，把该条从 medium 升到 high。人工改过的其它级别不覆盖。 */
    private int backfillThinkPhpRceSeverity(Connection conn) {
        String sql = "UPDATE sast_rules SET severity = 'high', update_time = CURRENT_TIMESTAMP "
                + "WHERE rule_name = 'php-thinkphp-invokefunction-rce' AND language = 'php' "
                + "AND LOWER(severity) = 'medium'";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            return ps.executeUpdate();
        } catch (SQLException e) {
            log.warn("[PHP_SAST] invokefunction 级别回填失败: {}", e.getMessage());
            return 0;
        }
    }

    private List<String> existingRuleNames(Connection conn) throws SQLException {
        List<String> names = new ArrayList<String>();
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT rule_name FROM sast_rules WHERE language = 'php'")) {
            while (rs.next()) {
                names.add(rs.getString(1));
            }
        }
        return names;
    }

    private boolean insertRule(Connection conn, String[] rule) {
        String sql = "INSERT INTO sast_rules "
                + "(rule_name, rule_description, language, severity, rule_type, pattern, "
                + "source_code_pattern, rule_schema_version, enabled, create_time, update_time) "
                + "VALUES (?, ?, 'php', ?, ?, ?, ?, 2, true, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, rule[0]);
            ps.setString(2, "PHP " + rule[2] + " 规则（" + rule[0] + "），漏洞类型 " + rule[3]
                    + "，配套 php-analysis-worker 污点引擎。");
            ps.setString(3, rule[1]);
            ps.setString(4, rule[3]);
            ps.setString(5, rule[4]);
            ps.setString(6, rule[4]);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            log.warn("[PHP_SAST] 规则入库失败 ruleName={} reason={}", rule[0], e.getMessage());
            return false;
        }
    }
}
