package com.codeaudit.code_audit_backend.component.nexus;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NexusPomAdapterUrlTest {

    @Test
    void nexus3_buildsStatusAndDownloadUrls() {
        assertEquals(
                "http://nx:8081/service/rest/v1/status",
                Nexus3PomAdapter.statusUrl("http://nx:8081/"));
        String download = Nexus3PomAdapter.searchDownloadUrl(
                "http://nx:8081", "maven-public", "org.springframework", "spring-core", "5.3.0");
        assertTrue(download.startsWith("http://nx:8081/service/rest/v1/search/assets/download?"));
        assertTrue(download.contains("repository=maven-public"));
        assertTrue(download.contains("maven.groupId=org.springframework"));
        assertTrue(download.contains("maven.artifactId=spring-core"));
        assertTrue(download.contains("maven.baseVersion=5.3.0"));
        assertTrue(download.contains("maven.extension=pom"));
        assertEquals(
                "http://nx:8081/repository/maven-public/org/springframework/spring-core/5.3.0/spring-core-5.3.0.pom",
                Nexus3PomAdapter.repositoryContentUrl(
                        "http://nx:8081", "maven-public", "org.springframework", "spring-core", "5.3.0"));
    }

    @Test
    void nexus2_buildsStatusAndContentUrls() {
        assertEquals(
                "http://nx:8081/service/local/status",
                Nexus2PomAdapter.statusUrl("http://nx:8081"));
        String content = Nexus2PomAdapter.artifactContentUrl(
                "http://nx:8081", "releases", "com.example", "lib", "1.0");
        assertTrue(content.startsWith("http://nx:8081/service/local/artifact/maven/content?"));
        assertTrue(content.contains("r=releases"));
        assertTrue(content.contains("g=com.example"));
        assertTrue(content.contains("a=lib"));
        assertTrue(content.contains("v=1.0"));
        assertTrue(content.contains("e=pom"));
        assertEquals(
                "http://nx:8081/content/repositories/releases/com/example/lib/1.0/lib-1.0.pom",
                Nexus2PomAdapter.repositoryContentUrl(
                        "http://nx:8081", "releases", "com.example", "lib", "1.0"));
    }
}
