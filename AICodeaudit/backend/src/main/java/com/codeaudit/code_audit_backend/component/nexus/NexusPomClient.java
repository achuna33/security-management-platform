package com.codeaudit.code_audit_backend.component.nexus;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.NexusConnectionTestRequest;
import com.codeaudit.code_audit_backend.dto.NexusConnectionTestResult;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * Nexus POM 客户端：按版本适配器拉取 Maven POM，供 SCA / 组件搜索解析链使用。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class NexusPomClient {

    private final ScaRuntimeConfig runtimeConfig;
    private final Nexus2PomAdapter nexus2PomAdapter;
    private final Nexus3PomAdapter nexus3PomAdapter;

    public byte[] fetchPom(String groupId, String artifactId, String version) {
        if (!runtimeConfig.isNexusEnabled()
                || !StringUtils.hasText(runtimeConfig.getNexusBaseUrl())
                || !StringUtils.hasText(groupId)
                || !StringUtils.hasText(artifactId)
                || !StringUtils.hasText(version)) {
            return null;
        }
        NexusEndpointConfig config = fromRuntime();
        try {
            NexusPomAdapter adapter = resolveAdapter(runtimeConfig.getNexusVersion(), config);
            if (adapter == null) {
                return null;
            }
            return adapter.fetchPom(config, groupId, artifactId, version);
        } catch (Exception ex) {
            log.debug("Nexus POM fetch failed {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
            return null;
        }
    }

    public NexusConnectionTestResult testConnection(NexusConnectionTestRequest request) {
        if (request == null || !StringUtils.hasText(request.getNexusBaseUrl())) {
            return NexusConnectionTestResult.failure("请填写 Nexus Base URL");
        }
        String password = request.getNexusPassword();
        if (!StringUtils.hasText(password) && runtimeConfig.isNexusPasswordConfigured()) {
            password = runtimeConfig.getNexusPassword();
        }
        NexusEndpointConfig config = NexusEndpointConfig.builder()
                .baseUrl(ScaRuntimeConfig.normalizeBaseUrl(request.getNexusBaseUrl()))
                .repository(StringUtils.hasText(request.getNexusRepository())
                        ? request.getNexusRepository().trim()
                        : runtimeConfig.getNexusRepository())
                .username(request.getNexusUsername() != null
                        ? request.getNexusUsername().trim()
                        : runtimeConfig.getNexusUsername())
                .password(password != null ? password : "")
                .timeoutSeconds(request.getNexusTimeoutSeconds() != null
                        ? ScaRuntimeConfig.normalizeNexusTimeoutSeconds(request.getNexusTimeoutSeconds())
                        : runtimeConfig.getNexusTimeoutSeconds())
                .build();
        String version = ScaRuntimeConfig.normalizeNexusVersion(request.getNexusVersion());
        try {
            NexusPomAdapter adapter = resolveAdapter(version, config);
            if (adapter == null) {
                return NexusConnectionTestResult.failure("无法探测 Nexus 版本，请确认地址与网络，或手动选择 NEXUS2/NEXUS3");
            }
            boolean ok = adapter.probeStatus(config);
            if (!ok) {
                return NexusConnectionTestResult.failure(
                        "已识别为 " + adapter.versionLabel() + "，但状态接口返回非成功响应");
            }
            return NexusConnectionTestResult.success(
                    adapter.versionLabel(),
                    "连接成功（" + adapter.versionLabel() + "）");
        } catch (Exception ex) {
            return NexusConnectionTestResult.failure("连接失败: " + ex.getMessage());
        }
    }

    private NexusEndpointConfig fromRuntime() {
        return NexusEndpointConfig.builder()
                .baseUrl(runtimeConfig.getNexusBaseUrl())
                .repository(runtimeConfig.getNexusRepository())
                .username(runtimeConfig.getNexusUsername())
                .password(runtimeConfig.getNexusPassword())
                .timeoutSeconds(runtimeConfig.getNexusTimeoutSeconds())
                .build();
    }

    NexusPomAdapter resolveAdapter(String version, NexusEndpointConfig config) throws Exception {
        String normalized = ScaRuntimeConfig.normalizeNexusVersion(version);
        if ("NEXUS3".equals(normalized)) {
            return nexus3PomAdapter;
        }
        if ("NEXUS2".equals(normalized)) {
            return nexus2PomAdapter;
        }
        // AUTO：先 NX3 再 NX2
        try {
            if (nexus3PomAdapter.probeStatus(config)) {
                return nexus3PomAdapter;
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            if (nexus2PomAdapter.probeStatus(config)) {
                return nexus2PomAdapter;
            }
        } catch (Exception ignored) {
            // fall through
        }
        return null;
    }
}
