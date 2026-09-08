package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.utils.archive.NestedJarDependencyReader;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

@Component
@RequiredArgsConstructor
@Slf4j
public class JarManifestDependencyParser {

    private final ScaRuntimeConfig scaRuntimeConfig;

    public List<ResolvedDependency> parseFromArchive(InputStream inputStream, String archiveLabel) throws IOException {
        return NestedJarDependencyReader.collectDependencies(
                inputStream,
                archiveLabel,
                scaRuntimeConfig.getJarUnpackMaxDepth());
    }
}
