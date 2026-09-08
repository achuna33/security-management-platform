package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.component.nexus.NexusPomClient;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.file.Path;

/**
 * Maven POM 解析链：制品内 / 本地 ~/.m2 → Nexus 私服。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class MavenPomResolver {

    private final NexusPomClient nexusPomClient;

    public byte[] resolve(String groupId, String artifactId, String version, Path scanRoot) {
        byte[] local = MavenLocalPomResolver.resolve(groupId, artifactId, version, scanRoot);
        if (local != null) {
            return local;
        }
        try {
            return nexusPomClient.fetchPom(groupId, artifactId, version);
        } catch (Exception ex) {
            log.debug("Nexus resolve skipped {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
            return null;
        }
    }

    public int maxParentDepth() {
        return MavenLocalPomResolver.maxParentDepth();
    }
}
