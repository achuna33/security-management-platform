package com.codeaudit.code_audit_backend.component.nexus;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Nexus Repository 2：Legacy Maven Artifact Content API。
 * <p>
 * {@code GET /service/local/artifact/maven/content?r=&g=&a=&v=&e=pom}
 */
@Component
public class Nexus2PomAdapter implements NexusPomAdapter {

    @Override
    public boolean probeStatus(NexusEndpointConfig config) throws Exception {
        int code = NexusHttpSupport.getStatusCode(statusUrl(config.getBaseUrl()), config);
        return code >= 200 && code < 300;
    }

    @Override
    public byte[] fetchPom(NexusEndpointConfig config, String groupId, String artifactId, String version)
            throws Exception {
        if (!StringUtils.hasText(config.getRepository())) {
            return null;
        }
        byte[] body = NexusHttpSupport.getBytes(
                artifactContentUrl(config.getBaseUrl(), config.getRepository(), groupId, artifactId, version),
                config, true);
        if (body != null && body.length > 0) {
            return body;
        }
        return NexusHttpSupport.getBytes(
                repositoryContentUrl(config.getBaseUrl(), config.getRepository(), groupId, artifactId, version),
                config, true);
    }

    static String statusUrl(String baseUrl) {
        return NexusHttpSupport.joinUrl(baseUrl, "/service/local/status");
    }

    static String artifactContentUrl(
            String baseUrl, String repository, String groupId, String artifactId, String version) {
        StringBuilder query = new StringBuilder();
        query.append("r=").append(NexusHttpSupport.encode(repository));
        query.append("&g=").append(NexusHttpSupport.encode(groupId));
        query.append("&a=").append(NexusHttpSupport.encode(artifactId));
        query.append("&v=").append(NexusHttpSupport.encode(version));
        query.append("&e=pom");
        return NexusHttpSupport.joinUrl(baseUrl, "/service/local/artifact/maven/content?" + query);
    }

    static String repositoryContentUrl(
            String baseUrl, String repository, String groupId, String artifactId, String version) {
        String contentPath = "/content/repositories/" + repository + "/"
                + groupId.replace('.', '/') + "/" + artifactId + "/" + version + "/"
                + artifactId + "-" + version + ".pom";
        return NexusHttpSupport.joinUrl(baseUrl, contentPath);
    }

    @Override
    public String versionLabel() {
        return "NEXUS2";
    }
}
