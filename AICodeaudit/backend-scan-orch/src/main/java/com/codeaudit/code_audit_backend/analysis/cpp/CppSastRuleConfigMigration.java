package com.codeaudit.code_audit_backend.analysis.cpp;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;

/** CPP_SAST 规则种子：ruleName=ruleCode 入 sast_rules（与 worker rules/rulepack.py 一一对应）。 */
@Component
@Slf4j
public class CppSastRuleConfigMigration implements ApplicationRunner {

    public static final List<String[]> CPP_RULES = Arrays.asList(
            new String[]{"cpp-command-injection", "critical", "TAINT", "COMMAND_INJECTION", "system|popen|execl|execv|posix_spawn 污点命令"},
            new String[]{"cpp-format-string", "high", "TAINT", "FORMAT_STRING", "printf|fprintf|sprintf|syslog 非字面量格式串"},
            new String[]{"cpp-buffer-overflow", "critical", "TAINT", "BUFFER_OVERFLOW", "strcpy|strcat|sprintf 污点源拷贝"},
            new String[]{"cpp-memory-copy-tainted-size", "high", "TAINT", "BUFFER_OVERFLOW", "memcpy|memmove 污点长度"},
            new String[]{"cpp-scanf-unbounded", "high", "TAINT", "BUFFER_OVERFLOW", "scanf|fscanf|sscanf 无宽度 %s"},
            new String[]{"cpp-path-traversal", "high", "TAINT", "PATH_TRAVERSAL", "fopen|open|unlink 污点路径"},
            new String[]{"cpp-sql-injection", "high", "TAINT", "SQL_INJECTION", "mysql_query|sqlite3_exec|PQexec 拼接"},
            new String[]{"cpp-use-after-free", "high", "TAINT", "USE_AFTER_FREE", "free|delete 后使用"},
            new String[]{"cpp-integer-truncation-alloc", "medium", "TAINT", "INTEGER_OVERFLOW", "malloc|calloc|realloc 污点长度算术"},
            new String[]{"cpp-insecure-temp-file", "medium", "PATTERN", "INSECURE_TEMP_FILE", "mktemp|tmpnam 竞态"},
            new String[]{"cpp-insecure-random", "medium", "PATTERN", "INSECURE_RANDOM", "rand|random 安全令牌"},
            new String[]{"cpp-weak-crypto", "medium", "PATTERN", "WEAK_CRYPTO", "MD5|SHA1|DES"},
            new String[]{"cpp-hardcoded-secret", "medium", "PATTERN", "HARDCODED_CREDENTIAL", "SECRET/PASSWORD/TOKEN/API_KEY 宏与字面量"},
            new String[]{"cpp-dangerous-api", "high", "PATTERN", "SECURITY_ISSUE", "gets 无长度上限"}
    );

    private final DataSource dataSource;

    public CppSastRuleConfigMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            if (!tableExists(conn)) {
                return;
            }
            int inserted = 0;
            int upgraded = 0;
            for (String[] rule : CPP_RULES) {
                if (exists(conn, rule[0])) {
                    // 存量行升级：类型/严重度与目录漂移时对齐
                    upgraded += alignExistingRule(conn, rule);
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, pattern, enabled, rule_schema_version, create_time, update_time) "
                                + "VALUES (?, ?, 'cpp', ?, ?, ?, 1, 2, CURRENT_TIMESTAMP(6), CURRENT_TIMESTAMP(6))")) {
                    ps.setString(1, rule[0]);
                    ps.setString(2, rule[4]);
                    ps.setString(3, rule[1]);
                    ps.setString(4, rule[3]);
                    ps.setString(5, rule[4]);
                    ps.executeUpdate();
                    inserted++;
                }
            }
            log.info("[CPP_SAST] 规则种子完成 新增={} 对齐={} 总量={}", inserted, upgraded, CPP_RULES.size());
        } catch (Exception e) {
            log.warn("CPP sast_rules 种子失败（不阻断启动）: {}", e.getMessage());
        }
    }

    private boolean tableExists(Connection conn) throws SQLException {
        // PHP 版同款健壮探测：null catalog + 大小写双查（H2/MySQL 元数据形态差异兼容）
        try (ResultSet rs = conn.getMetaData().getTables(null, null, "sast_rules", null)) {
            if (rs.next()) {
                return true;
            }
        }
        try (ResultSet rs = conn.getMetaData().getTables(null, null, "SAST_RULES", null)) {
            return rs.next();
        }
    }

    private boolean exists(Connection conn, String ruleName) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM sast_rules WHERE rule_name = ? LIMIT 1")) {
            ps.setString(1, ruleName);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    /** 存量行的 severity/rule_type 与目录漂移时对齐（用户改过 description/pattern/enabled 的不动）。 */
    private int alignExistingRule(Connection conn, String[] rule) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE sast_rules SET severity = ?, rule_type = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE rule_name = ? AND (severity <> ? OR rule_type <> ?)")) {
            ps.setString(1, rule[1]);
            ps.setString(2, rule[3]);
            ps.setString(3, rule[0]);
            ps.setString(4, rule[1]);
            ps.setString(5, rule[3]);
            return ps.executeUpdate();
        }
    }
}
