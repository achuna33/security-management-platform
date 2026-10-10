package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Maven Central 官方仓库 POM 地址拼装（网络行为由 MavenPomResolverTest 经 mock 覆盖）。
 */
class MavenCentralPomClientTest {

    @Test
    void pomUrlBuildsOfficialRepositoryPath() {
        assertEquals(
                "https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/2.7.18/spring-boot-dependencies-2.7.18.pom",
                MavenCentralPomClient.pomUrl("org.springframework.boot", "spring-boot-dependencies", "2.7.18"));
    }

    @Test
    void fetchPomRejectsBlankCoordinates() {
        MavenCentralPomClient client = new MavenCentralPomClient(
                org.mockito.Mockito.mock(com.codeaudit.code_audit_backend.config.ScaRuntimeConfig.class));
        assertNull(client.fetchPom(null, "a", "1"));
        assertNull(client.fetchPom("g", "", "1"));
        assertNull(client.fetchPom("g", "a", " "));
    }
}
