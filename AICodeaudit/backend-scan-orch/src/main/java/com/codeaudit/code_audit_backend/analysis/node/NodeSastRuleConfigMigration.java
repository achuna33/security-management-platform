package com.codeaudit.code_audit_backend.analysis.node;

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

@Component
@Slf4j
public class NodeSastRuleConfigMigration implements ApplicationRunner {

    public static final List<String[]> NODE_RULES = Arrays.asList(
            new String[]{"js-command-injection", "critical", "TAINT", "COMMAND_INJECTION", "child_process.exec|spawn|execSync"},
            new String[]{"js-code-execution", "medium", "TAINT", "DOM_XSS", "eval|Function|vm"},
            new String[]{"js-path-traversal", "high", "TAINT", "PATH_TRAVERSAL", "fs.readFile|writeFile"},
            new String[]{"js-ssrf", "high", "TAINT", "SSRF", "http.get|https.get|fetch|axios"},
            new String[]{"js-sql-injection", "high", "TAINT", "SQL_INJECTION", "query string concat"},
            new String[]{"js-nosql-injection", "high", "TAINT", "NOSQL_INJECTION", "mongodb find/aggregate"},
            new String[]{"js-template-injection", "high", "TAINT", "TEMPLATE_INJECTION", "ejs/pug/handlebars compile"},
            new String[]{"js-prototype-pollution", "high", "TAINT", "PROTOTYPE_POLLUTION", "__proto__|constructor.prototype|Object.assign"},
            new String[]{"js-open-redirect", "medium", "TAINT", "OPEN_REDIRECT", "res.redirect|ctx.redirect"},
            new String[]{"js-unsafe-deserialize", "high", "TAINT", "UNSAFE_DESERIALIZATION", "node-serialize unserialize"},
            new String[]{"js-pp-gadget", "high", "TAINT", "PROTOTYPE_POLLUTION", "node-pp-gadgets-v1 static gadget paths"}
    );

    private final DataSource dataSource;

    public NodeSastRuleConfigMigration(DataSource dataSource) {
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
            for (String[] rule : NODE_RULES) {
                if (exists(conn, rule[0])) {
                    // 存量行升级：类型/严重度与目录漂移时对齐（如 js-code-execution 旧值 CODE_EXECUTION/critical → DOM_XSS/medium）
                    upgraded += alignExistingRule(conn, rule);
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, pattern, enabled, rule_schema_version, create_time, update_time) "
                                + "VALUES (?, ?, 'javascript', ?, ?, ?, 1, 2, CURRENT_TIMESTAMP(6), CURRENT_TIMESTAMP(6))")) {
                    ps.setString(1, rule[0]);
                    ps.setString(2, rule[4]);
                    ps.setString(3, rule[1]);
                    ps.setString(4, rule[3]);
                    ps.setString(5, rule[4]);
                    ps.executeUpdate();
                    inserted++;
                }
            }
            log.info("[NODE_SAST] 规则种子完成 新增={} 对齐={} 总量={}", inserted, upgraded, NODE_RULES.size());
        } catch (Exception e) {
            log.warn("NODE sast_rules 种子失败（不阻断启动）: {}", e.getMessage());
        }
    }

    private boolean tableExists(Connection conn) throws SQLException {
        try (ResultSet rs = conn.getMetaData().getTables(conn.getCatalog(), null, "sast_rules", null)) {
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
