package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 解析 Bazel 旧版 {@code WORKSPACE} / {@code WORKSPACE.bazel} 中的 {@code maven_install} 依赖。
 */
@Component
@Slf4j
public class BazelWorkspaceMavenParser {

    private final BazelModuleParser bazelModuleParser;

    public BazelWorkspaceMavenParser(BazelModuleParser bazelModuleParser) {
        this.bazelModuleParser = bazelModuleParser;
    }

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        if (bytes == null || bytes.length == 0) {
            return new ArrayList<ResolvedDependency>();
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        if (!content.contains("maven_install") && !content.contains("artifact(")
                && !content.contains(":")) {
            return new ArrayList<ResolvedDependency>();
        }
        return bazelModuleParser.parse(bytes, sourcePath);
    }
}
