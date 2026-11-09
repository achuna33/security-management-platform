package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-B（TODO-214）：模式库装配解析回归——开关关=纯内置层（行为基线）、
 * 技能绑定/显式路径缺席回落内置层、增量生效版本指纹可辨。
 */
class SecurityConfigPatternResolverTest {

    @TempDir
    Path tempDir;

    @Test
    void 开关关闭_一律内置层() {
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForSkill("any-skill", false));
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForFile("/any/path.txt", false));
    }

    @Test
    void 技能绑定_非法id与缺席文件_回落内置层() {
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForSkill("../escape", true));
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForSkill(null, true));
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForSkill("no-such-skill-zzz", true));
    }

    @Test
    void 显式路径增量生效() throws Exception {
        Path overrides = tempDir.resolve("security-config.txt");
        Files.write(overrides, ("@RequiresPermission\nregex:@AuthCheck\\(.*\\)\n")
                .getBytes(StandardCharsets.UTF_8));

        SecurityConfigPatternLibrary resolved =
                SecurityConfigPatternResolver.resolveForFile(overrides.toString(), true);

        assertTrue(resolved.version().startsWith("builtin-31+ovr-2/"),
                "增量应并入并反映到版本指纹，实际: " + resolved.version());
        assertEquals(33, resolved.entries().size());
    }

    @Test
    void 显式路径不存在_回落内置层() {
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForFile(tempDir.resolve("absent.txt").toString(), true));
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForFile("", true));
        assertEquals(SecurityConfigPatternLibrary.builtin(),
                SecurityConfigPatternResolver.resolveForFile(null, true));
    }
}
