package com.codeaudit.code_audit_backend.analysis.csharp;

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
public class CsharpSastRuleConfigMigration implements ApplicationRunner {

    public static final List<String[]> CSHARP_RULES = Arrays.asList(
            new String[]{"csharp-sql-injection", "high", "TAINT", "SQL_INJECTION",
                    "SqlCommand / FromSqlRaw / ExecuteSqlRaw"},
            new String[]{"csharp-xss", "medium", "TAINT", "XSS", "Response.Write / Html.Raw"},
            new String[]{"csharp-path-traversal", "high", "TAINT", "PATH_TRAVERSAL", "File.Open / Path.Combine"},
            new String[]{"csharp-insecure-deserialization", "critical", "TAINT", "UNSAFE_DESERIALIZATION",
                    "BinaryFormatter / TypeNameHandling"},
            new String[]{"csharp-command-injection", "critical", "TAINT", "COMMAND_INJECTION", "Process.Start"},
            new String[]{"asp-sql-injection", "high", "TAINT", "SQL_INJECTION", "ADODB.Execute"},
            new String[]{"asp-xss", "medium", "TAINT", "XSS", "Response.Write / <%="},
            new String[]{"csharp-ssrf", "high", "TAINT", "SSRF", "HttpClient / GetAsync / WebRequest.Create"},
            new String[]{"csharp-xxe", "high", "TAINT", "XXE", "XmlDocument / XmlReader.Create"},
            new String[]{"csharp-ldap-injection", "high", "TAINT", "LDAP_INJECTION", "DirectorySearcher / DirectoryEntry"}
    );

    private final DataSource dataSource;

    public CsharpSastRuleConfigMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void run(ApplicationArguments args) {
        try (Connection conn = dataSource.getConnection()) {
            if (!tableExists(conn)) {
                return;
            }
            int inserted = 0;
            for (String[] rule : CSHARP_RULES) {
                if (exists(conn, rule[0])) {
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO sast_rules (rule_name, rule_description, language, severity, rule_type, pattern, enabled, rule_schema_version, create_time, update_time) "
                                + "VALUES (?, ?, 'csharp', ?, ?, ?, 1, 2, CURRENT_TIMESTAMP(6), CURRENT_TIMESTAMP(6))")) {
                    ps.setString(1, rule[0]);
                    ps.setString(2, rule[4]);
                    ps.setString(3, rule[1]);
                    ps.setString(4, rule[3]);
                    ps.setString(5, rule[4]);
                    ps.executeUpdate();
                    inserted++;
                }
            }
            log.info("[CSHARP_SAST] 规则种子完成 新增={} 总量={}", inserted, CSHARP_RULES.size());
        } catch (Exception e) {
            log.warn("CSHARP sast_rules 种子失败（不阻断启动）: {}", e.getMessage());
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
}
