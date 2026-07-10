package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.DifyEnvDefaults;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.sql.DataSource;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class ConnectionStatusService {

    private static final int HTTP_CONNECT_TIMEOUT_MS = 5000;
    private static final int HTTP_READ_TIMEOUT_MS = 8000;

    private final DataSource dataSource;
    private final EnvVariableRepository envVariableRepository;

    @Value("${spring.datasource.url}")
    private String datasourceUrl;

    @Value("${spring.neo4j.uri}")
    private String neo4jUri;

    @Value("${spring.neo4j.authentication.username}")
    private String neo4jUsername;

    @Value("${spring.neo4j.authentication.password}")
    private String neo4jPassword;

    public ConnectionStatusService(DataSource dataSource, EnvVariableRepository envVariableRepository) {
        this.dataSource = dataSource;
        this.envVariableRepository = envVariableRepository;
    }

    public Map<String, Object> checkAll() {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("checkedAt", Instant.now().toString());

        List<Map<String, Object>> services = new ArrayList<Map<String, Object>>();
        services.add(checkMysql());
        services.add(checkNeo4j());
        services.add(checkDify());
        result.put("services", services);
        return result;
    }

    private Map<String, Object> checkMysql() {
        Map<String, Object> item = baseItem("mysql", "MySQL", maskJdbcUrl(datasourceUrl));
        long start = System.currentTimeMillis();
        Connection connection = null;
        Statement statement = null;
        ResultSet resultSet = null;
        try {
            connection = dataSource.getConnection();
            statement = connection.createStatement();
            resultSet = statement.executeQuery("SELECT 1");
            if (resultSet.next() && resultSet.getInt(1) == 1) {
                markOk(item, "MySQL 连接正常", start);
            } else {
                markError(item, "MySQL 查询未返回预期结果", start);
            }
        } catch (Exception e) {
            markError(item, "MySQL 连接失败: " + safeMessage(e), start);
        } finally {
            closeQuietly(resultSet);
            closeQuietly(statement);
            closeQuietly(connection);
        }
        return item;
    }

    private Map<String, Object> checkNeo4j() {
        Map<String, Object> item = baseItem("neo4j", "Neo4j", neo4jUri);
        long start = System.currentTimeMillis();
        Driver driver = null;
        try {
            driver = GraphDatabase.driver(neo4jUri, AuthTokens.basic(neo4jUsername, neo4jPassword));
            org.neo4j.driver.Session session = driver.session();
            try {
                session.run("RETURN 1 AS ok").single();
                markOk(item, "Neo4j 连接正常", start);
            } finally {
                session.close();
            }
        } catch (Exception e) {
            markError(item, "Neo4j 连接失败: " + safeMessage(e), start);
        } finally {
            if (driver != null) {
                driver.close();
            }
        }
        return item;
    }

    private Map<String, Object> checkDify() {
        String apiUrl = resolveDifyApiUrl();
        String baseUrl = extractBase(apiUrl);
        Map<String, Object> item = baseItem("dify", "Dify", apiUrl);
        item.put("baseUrl", baseUrl);

        if (!StringUtils.hasText(apiUrl)) {
            markError(item, "未配置 DIFY_API_URL", 0L);
            return item;
        }

        long start = System.currentTimeMillis();
        HttpURLConnection connection = null;
        try {
            URL url = new URL(baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
            connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(HTTP_READ_TIMEOUT_MS);
            connection.setInstanceFollowRedirects(true);

            int statusCode = connection.getResponseCode();
            if (statusCode > 0 && statusCode < 500) {
                markOk(item, "Dify 服务可达 (HTTP " + statusCode + ")", start);
            } else {
                markError(item, "Dify 返回异常状态码: HTTP " + statusCode, start);
            }
        } catch (Exception e) {
            markError(item, "Dify 连接失败: " + safeMessage(e), start);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
        return item;
    }

    private String resolveDifyApiUrl() {
        String fromEnv = System.getenv("DIFY_API_URL");
        if (StringUtils.hasText(fromEnv)) {
            return fromEnv.trim();
        }
        try {
            EnvVariable envVariable = envVariableRepository.findByVarName("DIFY_API_URL").orElse(null);
            if (envVariable != null && envVariable.isEnabled() && StringUtils.hasText(envVariable.getVarValue())) {
                return envVariable.getVarValue().trim();
            }
        } catch (Exception ignored) {
            // fall through to default
        }
        return DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL;
    }

    private Map<String, Object> baseItem(String key, String label, String endpoint) {
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("key", key);
        item.put("label", label);
        item.put("endpoint", endpoint == null ? "" : endpoint);
        return item;
    }

    private void markOk(Map<String, Object> item, String message, long startMs) {
        item.put("status", "ok");
        item.put("message", message);
        item.put("latencyMs", elapsedMs(startMs));
    }

    private void markError(Map<String, Object> item, String message, long startMs) {
        item.put("status", "error");
        item.put("message", message);
        if (startMs > 0L) {
            item.put("latencyMs", elapsedMs(startMs));
        }
    }

    private long elapsedMs(long startMs) {
        if (startMs <= 0L) {
            return 0L;
        }
        return Math.max(0L, System.currentTimeMillis() - startMs);
    }

    private String maskJdbcUrl(String jdbcUrl) {
        if (!StringUtils.hasText(jdbcUrl)) {
            return "";
        }
        return jdbcUrl.replaceAll("(?i)(password=)[^&]*", "$1******");
    }

    private String extractBase(String apiUrl) {
        if (!StringUtils.hasText(apiUrl)) {
            return DifyEnvDefaults.LOCAL_DEV_BASE_URL;
        }
        int idx = apiUrl.indexOf("/v1/");
        if (idx > 0) {
            return apiUrl.substring(0, idx);
        }
        try {
            URI uri = new URI(apiUrl.trim());
            if (StringUtils.hasText(uri.getScheme()) && StringUtils.hasText(uri.getHost())) {
                StringBuilder sb = new StringBuilder();
                sb.append(uri.getScheme()).append("://").append(uri.getHost());
                if (uri.getPort() > 0) {
                    sb.append(":").append(uri.getPort());
                }
                return sb.toString();
            }
        } catch (Exception ignored) {
            // fall through
        }
        return DifyEnvDefaults.LOCAL_DEV_BASE_URL;
    }

    private String safeMessage(Exception e) {
        if (e == null || e.getMessage() == null || e.getMessage().trim().isEmpty()) {
            return e == null ? "未知错误" : e.getClass().getSimpleName();
        }
        return e.getMessage().trim();
    }

    private void closeQuietly(AutoCloseable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (Exception ignored) {
            // ignore
        }
    }
}
