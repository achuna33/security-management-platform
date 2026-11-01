package com.codeaudit.code_audit_backend.analysis.python;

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

/** PYTHON_SAST 规则种子：ruleName=ruleCode 入 sast_rules（与 worker rules/rulepack.py 一一对应）。 */
@Component
@Slf4j
public class PythonSastRuleConfigMigration implements ApplicationRunner {

    public static final List<String[]> PYTHON_RULES = Arrays.asList(
            new String[]{"python-sql-injection-raw-execute", "high", "TAINT", "SQL_INJECTION", "cursor.execute/conn.execute SQL 拼接（+/%/format/f-string）"},
            new String[]{"python-sql-injection-sqlalchemy-text", "high", "TAINT", "SQL_INJECTION", "sqlalchemy text()/engine.execute 拼接"},
            new String[]{"python-command-injection", "critical", "TAINT", "COMMAND_INJECTION", "os.system|os.popen|subprocess shell=True"},
            new String[]{"python-code-execution", "critical", "TAINT", "CODE_EXECUTION", "eval|exec|compile 污点输入"},
            new String[]{"python-path-traversal", "high", "TAINT", "PATH_TRAVERSAL", "open|os.path.join|shutil 污点路径"},
            new String[]{"python-pickle-deserialization", "critical", "TAINT", "INSECURE_DESERIALIZATION", "pickle.loads|shelve.open"},
            new String[]{"python-yaml-deserialization", "high", "TAINT", "INSECURE_DESERIALIZATION", "yaml.load 非 SafeLoader"},
            new String[]{"python-ssrf", "high", "TAINT", "SSRF", "requests|urllib.request.urlopen|httpx 污点 URL"},
            new String[]{"python-xss-template", "high", "TAINT", "XSS", "Markup|render_template_string|mark_safe|jinja |safe"},
            new String[]{"python-xxe", "high", "TAINT", "XXE", "xml.etree|lxml|minidom 解析污点 XML"},
            new String[]{"python-open-redirect", "medium", "TAINT", "OPEN_REDIRECT", "flask.redirect|django redirect 污点目标"},
            new String[]{"python-hardcoded-secret", "medium", "PATTERN", "HARDCODED_CREDENTIAL", "SECRET/PASSWORD/TOKEN/API_KEY 字面量"},
            new String[]{"python-weak-crypto", "medium", "PATTERN", "WEAK_CRYPTO", "hashlib.md5|sha1|hashlib.new('md5')"},
            new String[]{"python-debug-enabled", "medium", "PATTERN", "DEBUG_ENABLED", "app.run(debug=True)|Django DEBUG=True"}
    );

    private final DataSource dataSource;

    public PythonSastRuleConfigMigration(DataSource dataSource) {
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
            for (String[] rule : PYTHON_RULES) {
                if (exists(conn, rule[0])) {
                    // 存量行升级：类型/严重度与目录漂移时对齐
                    upgraded += alignExistingRule(conn, rule);
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, pattern, enabled, rule_schema_version, create_time, update_time) "
                                + "VALUES (?, ?, 'python', ?, ?, ?, 1, 2, CURRENT_TIMESTAMP(6), CURRENT_TIMESTAMP(6))")) {
                    ps.setString(1, rule[0]);
                    ps.setString(2, rule[4]);
                    ps.setString(3, rule[1]);
                    ps.setString(4, rule[3]);
                    ps.setString(5, rule[4]);
                    ps.executeUpdate();
                    inserted++;
                }
            }
            log.info("[PYTHON_SAST] 规则种子完成 新增={} 对齐={} 总量={}", inserted, upgraded, PYTHON_RULES.size());
        } catch (Exception e) {
            log.warn("PYTHON sast_rules 种子失败（不阻断启动）: {}", e.getMessage());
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
