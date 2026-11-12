package com.codeaudit.code_audit_backend.engine.install;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.engine.EngineRegistryService;
import com.codeaudit.code_audit_backend.engine.EngineRegistryProperties;
import com.codeaudit.code_audit_backend.model.EngineInstallCommand;
import com.codeaudit.code_audit_backend.repository.EngineInstallCommandRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 安装命令生命周期：生成（一次性 token）→ 容器内 bootstrap 拉取 config/package →
 * 执行回传 report → 记录在案。FAILED 允许在有效期内重试下载，SUCCEEDED/REVOKED/EXPIRED
 * 终态后 token 失效。
 */
@Service
public class EngineInstallService implements EngineRegistryService.EngineInstallBinder {

    private static final Logger log = LoggerFactory.getLogger(EngineInstallService.class);
    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;
    private static final List<String> TERMINAL_STATUSES = Arrays.asList(
            EngineInstallCommand.STATUS_SUCCEEDED,
            EngineInstallCommand.STATUS_REVOKED,
            EngineInstallCommand.STATUS_EXPIRED);
    private static final List<String> ACTIVE_STATUSES = Arrays.asList(
            EngineInstallCommand.STATUS_CREATED,
            EngineInstallCommand.STATUS_DOWNLOADING,
            EngineInstallCommand.STATUS_INSTALLING);

    private final EngineInstallCommandRepository repository;
    private final EngineInstallProperties properties;
    private final EngineInstallSupport support;
    private final EngineRegistryProperties registryProperties;
    private final SecureRandom random = new SecureRandom();
    private final Clock clock;

    /** 生产构造器：双构造器场景需显式标注，避免 Spring 回退默认构造器。 */
    @Autowired
    public EngineInstallService(EngineInstallCommandRepository repository,
                                EngineInstallProperties properties,
                                EngineInstallSupport support,
                                EngineRegistryProperties registryProperties) {
        this(repository, properties, support, registryProperties, Clock.systemUTC());
    }

    public EngineInstallService(EngineInstallCommandRepository repository,
                                EngineInstallProperties properties,
                                EngineInstallSupport support,
                                EngineRegistryProperties registryProperties,
                                Clock clock) {
        this.repository = repository;
        this.properties = properties;
        this.support = support;
        this.registryProperties = registryProperties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    // ── 查询：可安装引擎（含安装包就绪状态）────────────────────────────

    public List<Map<String, Object>> installableEngines() {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        Map<String, JSONObject> packages = distPackagesByCode();
        for (EngineInstallSupport.Spec spec : EngineInstallSupport.specs().values()) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("engineCode", spec.getEngineCode());
            row.put("engineName", spec.getEngineName());
            row.put("defaultPort", spec.getDefaultPort());
            row.put("runtimeLabel", spec.getRuntimeLabel());
            row.put("runtimeCheck", spec.getRuntimeCheck());
            JSONObject pkg = packages.get(spec.getEngineCode());
            row.put("packageReady", pkg != null);
            row.put("packageVersion", pkg != null ? pkg.getString("version") : null);
            row.put("packageSizeBytes", pkg != null ? pkg.getLong("sizeBytes") : null);
            row.put("workerTokenConfigured", StringUtils.hasText(support.workerToken(spec.getEngineCode())));
            row.put("dispatchEnabled", support.dispatchEnabled(spec.getEngineCode()));
            out.add(row);
        }
        return out;
    }

    // ── 命令生成与查询────────────────────────────────────────────────

    @Transactional
    public Map<String, Object> create(String engineCode, String serverBaseUrl, Integer ttlMinutes,
                                      Integer portOverride, String operator) {
        if (!properties.isEnabled()) {
            throw new InstallException(503, "engine install disabled");
        }
        String code = engineCode == null ? "" : engineCode.trim().toUpperCase();
        if (!registryProperties.isAllowedEngineCode(code)) {
            throw new InstallException(400, "engineCode is not in the whitelist: " + code);
        }
        EngineInstallSupport.Spec spec = EngineInstallSupport.spec(code);
        if (spec == null) {
            throw new InstallException(400, "engine has no install spec: " + code);
        }
        JSONObject pkg = distPackagesByCode().get(code);
        if (pkg == null) {
            throw new InstallException(409, "engine package not ready, run scripts/pack-engine-dist.sh "
                    + code + " first and place it under " + properties.getDistDir());
        }
        String base = normalizeBaseUrl(resolveBaseUrl(serverBaseUrl));
        int ttl = ttlMinutes == null ? properties.getTokenTtlMinutes() : ttlMinutes;
        int maxTtl = Math.max(1, properties.getMaxTokenTtlMinutes());
        if (ttl < 1 || ttl > maxTtl) {
            throw new InstallException(400, "ttlMinutes must be 1.." + maxTtl);
        }
        if (portOverride != null && (portOverride < 1 || portOverride > 65535)) {
            throw new InstallException(400, "portOverride must be 1-65535");
        }
        Instant now = clock.instant();
        EngineInstallCommand command = new EngineInstallCommand();
        command.setToken(newToken());
        command.setEngineCode(code);
        command.setServerBaseUrl(base);
        command.setPortOverride(portOverride);
        command.setStatus(EngineInstallCommand.STATUS_CREATED);
        command.setInstanceSecret(newToken());
        command.setExpiresAt(now.plusSeconds(ttl * 60L));
        command.setCreatedBy(StringUtils.hasText(operator) ? operator : "unknown");
        command.setCreatedAt(now);
        repository.save(command);
        log.info("engine install command created: engine={} id={} ttl={}min operator={}",
                code, command.getId(), ttl, command.getCreatedBy());
        Map<String, Object> view = toView(command, false);
        view.put("command", renderCommand(base, command.getToken()));
        return view;
    }

    @Transactional
    public List<Map<String, Object>> list() {
        expireStale();
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (EngineInstallCommand command : repository.findTop200ByOrderByCreatedAtDesc()) {
            out.add(toView(command, true));
        }
        return out;
    }

    @Transactional
    public Map<String, Object> revoke(Long id) {
        EngineInstallCommand command = repository.findById(id)
                .orElseThrow(() -> new InstallException(404, "install command not found: " + id));
        if (TERMINAL_STATUSES.contains(command.getStatus())) {
            throw new InstallException(409, "command already terminal: " + command.getStatus());
        }
        command.setStatus(EngineInstallCommand.STATUS_REVOKED);
        command.setResultMessage("revoked by operator");
        repository.save(command);
        return toView(command, true);
    }

    // ── Agent 侧：token 解析与状态推进──────────────────────────────

    /** 按 token 取仍可用（未终态、未过期）的命令；过期惰性置 EXPIRED。 */
    @Transactional
    public EngineInstallCommand resolveActive(String token) {
        EngineInstallCommand command = repository.findByToken(token == null ? "" : token.trim()).orElse(null);
        if (command == null) {
            throw new InstallException(404, "unknown install token");
        }
        if (TERMINAL_STATUSES.contains(command.getStatus())) {
            throw new InstallException(409, "install command is " + command.getStatus());
        }
        if (command.getExpiresAt() != null && clock.instant().isAfter(command.getExpiresAt())) {
            command.setStatus(EngineInstallCommand.STATUS_EXPIRED);
            repository.save(command);
            throw new InstallException(409, "install command expired");
        }
        return command;
    }

    @Transactional
    public EngineInstallCommand markDownloading(EngineInstallCommand command, String packageVersion) {
        command.setStatus(EngineInstallCommand.STATUS_DOWNLOADING);
        if (StringUtils.hasText(packageVersion)) {
            command.setPackageVersion(packageVersion);
        }
        return repository.save(command);
    }

    @Transactional
    public EngineInstallCommand report(EngineInstallCommand command, String phase, String hostname,
                                       String ip, Integer port, Boolean artifactAccessible,
                                       String message, String logTail) {
        Instant now = clock.instant();
        boolean knownHost = StringUtils.hasText(hostname);
        if (knownHost && command.getExecutedAt() == null) {
            command.setExecutedAt(now);
        }
        if (knownHost && StringUtils.hasText(command.getExecutedHostname())) {
            // 已记录过执行节点，保持首次来源（防重试时漂移）
        } else if (knownHost) {
            command.setExecutedHostname(hostname);
        }
        if (StringUtils.hasText(ip) && !StringUtils.hasText(command.getExecutedIp())) {
            command.setExecutedIp(ip);
        }
        if (artifactAccessible != null) {
            command.setArtifactAccessible(artifactAccessible);
        }
        if ("started".equals(phase)) {
            command.setStatus(EngineInstallCommand.STATUS_INSTALLING);
            if (port != null && port >= 1 && port <= 65535) {
                command.setExecutedPort(port);
            }
        } else if ("success".equals(phase)) {
            if (port != null && port >= 1 && port <= 65535) {
                command.setExecutedPort(port);
            }
            command.setStatus(EngineInstallCommand.STATUS_SUCCEEDED);
            command.setBoundInstanceKey(buildInstanceKey(command.getExecutedHostname(), command.getExecutedPort()));
            command.setResultMessage(StringUtils.hasText(message) ? trim(message, 1024) : "installed");
            command.setLogExcerpt(StringUtils.hasText(logTail) ? trim(logTail, 2048) : null);
        } else if ("failed".equals(phase)) {
            command.setStatus(EngineInstallCommand.STATUS_FAILED);
            command.setResultMessage(trim(StringUtils.hasText(message) ? message : "install failed", 1024));
            command.setLogExcerpt(StringUtils.hasText(logTail) ? trim(logTail, 2048) : null);
        } else {
            throw new InstallException(400, "phase must be started|success|failed");
        }
        return repository.save(command);
    }

    /**
     * 心跳侧绑定入口：实例注册/心跳时，若存在引擎与实例键匹配且未绑定（bound=false）
     * 的成功安装记录，回填 install_secret/provenance/artifact_accessible（ADR-8 信任锚）。
     */
    @Override
    public EngineRegistryService.EngineInstallBinding bind(String engineCode, String instanceKey,
                                                           String hostname, Integer port) {
        EngineInstallCommand command = bindInstanceIfMatched(engineCode, instanceKey, hostname, port);
        if (command == null) {
            return null;
        }
        return new EngineRegistryService.EngineInstallBinding(
                command.getInstanceSecret(), command.getArtifactAccessible());
    }

    @Transactional
    public EngineInstallCommand bindInstanceIfMatched(String engineCode, String instanceKey,
                                                      String hostname, Integer port) {
        List<EngineInstallCommand> candidates = repository
                .findTop5ByEngineCodeAndStatusOrderByCreatedAtDesc(engineCode,
                        EngineInstallCommand.STATUS_SUCCEEDED);
        for (EngineInstallCommand command : candidates) {
            if (Boolean.TRUE.equals(command.getBound())) {
                continue;
            }
            boolean keyMatch = StringUtils.hasText(instanceKey) && StringUtils.hasText(command.getBoundInstanceKey())
                    && instanceKey.equals(command.getBoundInstanceKey());
            boolean hostPortMatch = StringUtils.hasText(hostname)
                    && hostname.equalsIgnoreCase(command.getExecutedHostname())
                    && (command.getExecutedPort() == null || port == null
                        || port.intValue() == command.getExecutedPort().intValue());
            if (keyMatch || hostPortMatch) {
                command.setBoundInstanceKey(StringUtils.hasText(instanceKey)
                        ? instanceKey : buildInstanceKey(command.getExecutedHostname(), command.getExecutedPort()));
                command.setBound(Boolean.TRUE);
                repository.save(command);
                return command;
            }
        }
        return null;
    }

    @Transactional
    public void expireStale() {
        Instant now = clock.instant();
        for (EngineInstallCommand command : repository.findTop200ByOrderByCreatedAtDesc()) {
            if (ACTIVE_STATUSES.contains(command.getStatus())
                    && command.getExpiresAt() != null && now.isAfter(command.getExpiresAt())) {
                command.setStatus(EngineInstallCommand.STATUS_EXPIRED);
                repository.save(command);
            }
        }
    }

    // ── config 视图（bootstrap 拉取）────────────────────────────────

    public Map<String, Object> buildConfig(EngineInstallCommand command, String requestBase) {
        EngineInstallSupport.Spec spec = EngineInstallSupport.spec(command.getEngineCode());
        JSONObject pkg = distPackagesByCode().get(command.getEngineCode());
        Map<String, Object> config = new LinkedHashMap<String, Object>();
        config.put("engineCode", command.getEngineCode());
        config.put("engineName", spec != null ? spec.getEngineName() : command.getEngineCode());
        int port = command.getPortOverride() != null
                ? command.getPortOverride()
                : (spec != null ? spec.getDefaultPort() : 0);
        config.put("port", port);
        config.put("packageUrl", command.getServerBaseUrl() + "/internal/engine-install/"
                + command.getToken() + "/package");
        config.put("packageVersion", pkg != null ? pkg.getString("version") : null);
        config.put("packageSha256", pkg != null ? pkg.getString("sha256") : null);
        config.put("packageFile", pkg != null ? pkg.getString("file") : null);
        String heartbeatBase = StringUtils.hasText(command.getServerBaseUrl())
                ? command.getServerBaseUrl() : normalizeBaseUrl(requestBase);
        config.put("heartbeatServerUrl", heartbeatBase + "/internal/engine-heartbeat");
        config.put("heartbeatToken", registryProperties.getHeartbeatToken());
        config.put("heartbeatIntervalSeconds", registryProperties.getHeartbeatIntervalSeconds());
        config.put("instanceSecret", command.getInstanceSecret());
        config.put("workerToken", support.workerToken(command.getEngineCode()));
        config.put("runtimeCheck", spec != null ? spec.getRuntimeCheck() : "true");
        config.put("runtimeLabel", spec != null ? spec.getRuntimeLabel() : "");
        config.put("artifactDir", properties.getArtifactDir());
        config.put("installDir", "aic-engine/" + command.getEngineCode());
        return config;
    }

    /** config 的 shell env 格式（KEY='value'，bootstrap eval 使用，免 jq 依赖）。 */
    public String buildConfigEnv(Map<String, Object> config) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Object> entry : config.entrySet()) {
            Object value = entry.getValue();
            String text = value == null ? "" : String.valueOf(value);
            sb.append(entry.getKey()).append("='")
                    .append(text.replace("'", "'\\''")).append("'\n");
        }
        return sb.toString();
    }

    // ── 安装包文件解析───────────────────────────────────────────────

    public Path packageFile(String engineCode) {
        JSONObject pkg = distPackagesByCode().get(engineCode);
        if (pkg == null) {
            throw new InstallException(409, "engine package not ready: " + engineCode);
        }
        Path file = distDir().resolve(pkg.getString("file"));
        if (!Files.isRegularFile(file)) {
            throw new InstallException(409, "engine package file missing: " + file);
        }
        try {
            long size = Files.size(file);
            if (size <= 0 || size > properties.getMaxPackageBytes()) {
                throw new InstallException(413, "engine package size out of range: " + size);
            }
        } catch (IOException e) {
            throw new InstallException(500, "engine package stat failed: " + e.getMessage());
        }
        return file;
    }

    public Map<String, JSONObject> distPackagesByCode() {
        Path index = distDir().resolve("index.json");
        if (!Files.isRegularFile(index)) {
            return new LinkedHashMap<String, JSONObject>();
        }
        try {
            String json = new String(Files.readAllBytes(index), StandardCharsets.UTF_8);
            JSONObject root = JSON.parseObject(json);
            Map<String, JSONObject> byCode = new LinkedHashMap<String, JSONObject>();
            if (root != null && root.containsKey("packages")) {
                for (Object item : root.getJSONArray("packages")) {
                    JSONObject pkg = (JSONObject) item;
                    String code = pkg.getString("engineCode");
                    if (StringUtils.hasText(code)) {
                        byCode.put(code.trim().toUpperCase(), pkg);
                    }
                }
            }
            return byCode;
        } catch (Exception e) {
            log.warn("engine dist index.json unreadable: {}", e.getMessage());
            return new LinkedHashMap<String, JSONObject>();
        }
    }

    // ── 地址解析与工具───────────────────────────────────────────────

    /** 命令中的 Server 基地址：配置覆盖 > 调用方显式传入（可为空）。 */
    public String resolveBaseUrl(String requested) {
        if (StringUtils.hasText(properties.getAdvertisedBaseUrl())) {
            return properties.getAdvertisedBaseUrl();
        }
        return StringUtils.hasText(requested) ? requested : "";
    }

    public static String renderCommand(String baseUrl, String token) {
        return "curl -fsSL " + baseUrl + "/internal/engine-install/" + token + "/bootstrap.sh | bash";
    }

    public static String normalizeBaseUrl(String baseUrl) {
        String base = baseUrl == null ? "" : baseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    private String newToken() {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String buildInstanceKey(String hostname, Integer port) {
        if (!StringUtils.hasText(hostname)) {
            return null;
        }
        return hostname + ":" + (port != null ? port.intValue() : 0);
    }

    private Map<String, Object> toView(EngineInstallCommand command, boolean withCommand) {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        view.put("id", command.getId());
        view.put("token", command.getToken());
        view.put("tokenShort", command.getToken() == null || command.getToken().length() <= 8
                ? command.getToken() : command.getToken().substring(0, 8));
        view.put("engineCode", command.getEngineCode());
        EngineInstallSupport.Spec spec = EngineInstallSupport.spec(command.getEngineCode());
        view.put("engineName", spec != null ? spec.getEngineName() : command.getEngineCode());
        view.put("serverBaseUrl", command.getServerBaseUrl());
        view.put("status", command.getStatus());
        view.put("expiresAt", formatTime(command.getExpiresAt()));
        view.put("createdAt", formatTime(command.getCreatedAt()));
        view.put("createdBy", command.getCreatedBy());
        view.put("executedAt", formatTime(command.getExecutedAt()));
        view.put("executedHostname", command.getExecutedHostname());
        view.put("executedIp", command.getExecutedIp());
        view.put("executedPort", command.getExecutedPort());
        view.put("boundInstanceKey", command.getBoundInstanceKey());
        view.put("artifactAccessible", command.getArtifactAccessible());
        view.put("packageVersion", command.getPackageVersion());
        view.put("resultMessage", command.getResultMessage());
        if (withCommand) {
            view.put("command", renderCommand(command.getServerBaseUrl(), command.getToken()));
        }
        return view;
    }

    private static String formatTime(Instant instant) {
        return instant == null ? null : ISO.format(instant.atOffset(ZoneOffset.UTC));
    }

    private static String trim(String value, int max) {
        if (value == null) {
            return null;
        }
        String compact = value.replaceAll("\\s+", " ").trim();
        return compact.length() <= max ? compact : compact.substring(0, max);
    }

    public Path distDir() {
        return Paths.get(properties.getDistDir()).toAbsolutePath().normalize();
    }

    /** 业务异常：code 同时用作 HTTP 状态。 */
    public static class InstallException extends RuntimeException {
        private final int status;

        public InstallException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
