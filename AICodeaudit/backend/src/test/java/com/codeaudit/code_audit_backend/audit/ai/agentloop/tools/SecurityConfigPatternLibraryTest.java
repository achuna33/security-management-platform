package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-B（TODO-214）：模式库双层结构/版本指纹/增量文件解析/正则防线回归。
 */
class SecurityConfigPatternLibraryTest {

    @TempDir
    Path tempDir;

    @Test
    void 内置层_31条_版本前缀稳定() {
        SecurityConfigPatternLibrary builtin = SecurityConfigPatternLibrary.builtin();
        assertEquals(31, builtin.entries().size(), "26 平移 + 5 补充（SecurityFilterChain/authorizeHttpRequests/SaInterceptor/SaTokenConfig/ShiroFilterFactoryBean）");
        assertTrue(builtin.version().startsWith("builtin-31+ovr-0/"),
                "版本指纹应带内置数与零增量标记，实际: " + builtin.version());
        assertEquals(31, builtin.substringPatterns().size(), "内置层全部为子串匹配");
        assertTrue(builtin.compiledRegexPatterns().isEmpty(), "内置层无正则条目");
    }

    @Test
    void 注册类模式_四条() {
        SecurityConfigPatternLibrary builtin = SecurityConfigPatternLibrary.builtin();
        assertTrue(builtin.isRegistrationKind("addInterceptor"));
        assertTrue(builtin.isRegistrationKind("@WebFilter"));
        assertTrue(builtin.isRegistrationKind("security-constraint"));
        assertTrue(builtin.isRegistrationKind("SaInterceptor"));
        assertFalse(builtin.isRegistrationKind("jwt"));
        assertFalse(builtin.isRegistrationKind("SecurityConfig"));
    }

    @Test
    void 双层合并_增量去重_版本指纹变化() {
        SecurityConfigPatternLibrary builtin = SecurityConfigPatternLibrary.builtin();
        List<SecurityConfigPatternLibrary.Entry> overrides = new ArrayList<SecurityConfigPatternLibrary.Entry>();
        overrides.addAll(SecurityConfigPatternLibrary.loadOverrides(writeFile(
                "# 自研鉴权\n"
                + "@RequiresPermission\n"
                + "regex:@AuthCheck\\(.*\\)\n"
                + "jwt\n"
                + "regex:[invalid(\n")));
        assertEquals(3, overrides.size(), "load 层只拒非法正则；与内置去重是 merge 层职责");

        SecurityConfigPatternLibrary merged = SecurityConfigPatternLibrary.merge(builtin, overrides);
        assertEquals(33, merged.entries().size(), "31 内置 + 2 增量（jwt 与内置重复被 merge 去重）");
        assertTrue(merged.version().startsWith("builtin-31+ovr-2/"));
        assertNotEquals(builtin.version(), merged.version(), "版本指纹必须随增量变化");
        assertEquals(32, merged.substringPatterns().size());
        assertEquals(1, merged.compiledRegexPatterns().size(), "正则条目预编译");

        // 与内置重复的增量整体为空 → 返回原实例（零开销）
        List<SecurityConfigPatternLibrary.Entry> dupOnly = new ArrayList<SecurityConfigPatternLibrary.Entry>();
        dupOnly.addAll(SecurityConfigPatternLibrary.loadOverrides(writeFile("jwt\n")));
        assertEquals(builtin, SecurityConfigPatternLibrary.merge(builtin, dupOnly));
    }

    @Test
    void 增量文件解析_注释空行长度帽_条目帽() throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("# 全注释\n\n");
        sb.append("@A # 尾注释\n");
        sb.append("regex:@B\\d+\n");
        sb.append("\n");
        sb.append(tooLong());
        List<SecurityConfigPatternLibrary.Entry> entries =
                SecurityConfigPatternLibrary.loadOverrides(writeFile(sb.toString()));
        assertEquals(2, entries.size());
        assertEquals("@A", entries.get(0).pattern());
        assertFalse(entries.get(0).isRegex());
        assertTrue(entries.get(0).isOverride());
        assertEquals("@B\\d+", entries.get(1).pattern());
        assertTrue(entries.get(1).isRegex());
        assertFalse(entries.get(1).isRegistration(), "增量默认非注册类（截断豁免只给内置注册事实模式）");
    }

    @Test
    void 增量文件_条目帽256() throws Exception {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            sb.append("@Pattern").append(i).append('\n');
        }
        List<SecurityConfigPatternLibrary.Entry> entries =
                SecurityConfigPatternLibrary.loadOverrides(writeFile(sb.toString()));
        assertEquals(SecurityConfigPatternLibrary.MAX_OVERRIDE_ENTRIES, entries.size());
    }

    @Test
    void 增量文件_不存在或路径非法_空增量() {
        assertTrue(SecurityConfigPatternLibrary.loadOverrides(tempDir.resolve("absent.txt")).isEmpty());
        assertTrue(SecurityConfigPatternLibrary.loadOverrides(null).isEmpty());
    }

    private Path writeFile(String content) {
        try {
            Path file = tempDir.resolve("patterns-" + System.nanoTime() + ".txt");
            Files.write(file, content.getBytes(StandardCharsets.UTF_8));
            return file;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String tooLong() {
        StringBuilder sb = new StringBuilder("@");
        for (int i = 0; i < SecurityConfigPatternLibrary.MAX_PATTERN_LENGTH; i++) {
            sb.append('x');
        }
        return sb.toString();
    }
}
