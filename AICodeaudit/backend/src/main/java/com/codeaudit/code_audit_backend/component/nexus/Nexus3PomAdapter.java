package com.codeaudit.code_audit_backend.component.nexus;

import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Nexus Repository 3：Search Assets Download API。
 * <p>
 * 文档：https://help.sonatype.com/en/search-api.html
 * {@code GET /service/rest/v1/search/assets/download}
 */
@Component
public class Nexus3PomAdapter implements NexusPomAdapter {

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
                searchDownloadUrl(config.getBaseUrl(), config.getRepository(), groupId, artifactId, version),
                config, true);
        if (body != null && body.length > 0) {
            return body;
        }
        return NexusHttpSupport.getBytes(
                repositoryContentUrl(config.getBaseUrl(), config.getRepository(), groupId, artifactId, version),
                config, true);
    }

    static String statusUrl(String baseUrl) {
        return NexusHttpSupport.joinUrl(baseUrl, "/service/rest/v1/status");
    }

    static String searchDownloadUrl(
            String baseUrl, String repository, String groupId, String artifactId, String version) {
        StringBuilder query = new StringBuilder();
        query.append("repository=").append(NexusHttpSupport.encode(repository));
        query.append("&maven.groupId=").append(NexusHttpSupport.encode(groupId));
        query.append("&maven.artifactId=").append(NexusHttpSupport.encode(artifactId));
        query.append("&maven.baseVersion=").append(NexusHttpSupport.encode(version));
        query.append("&maven.extension=pom");
        query.append("&maven.classifier=");
        return NexusHttpSupport.joinUrl(baseUrl, "/service/rest/v1/search/assets/download?" + query);
    }

    static String repositoryContentUrl(
            String baseUrl, String repository, String groupId, String artifactId, String version) {
        String contentPath = "/repository/" + repository + "/"
                + groupId.replace('.', '/') + "/" + artifactId + "/" + version + "/"
                + artifactId + "-" + version + ".pom";
        return NexusHttpSupport.joinUrl(baseUrl, contentPath);
    }

    @Override
    public String versionLabel() {
        return "NEXUS3";
    }
}
