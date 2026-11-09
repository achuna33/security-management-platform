package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * TODO-212/PR-B（TODO-214）：安全配置检索模式库——双层（内置默认 + 项目级增量）。
 *
 * <p>缺口背景：原 33 模式硬编码（子串匹配），自研鉴权注解/非 Spring 系框架/Kotlin 全部盲区。
 * 本库外置化后：内置层语义平移并补充现代 Spring Security/sa-token/Shiro 常见形态；
 * 项目级增量经技能包 patterns 文件热加载（格式见 {@link #loadOverrides(Path)}）。</p>
 *
 * <p>守门纪律（不变）：NOT_FOUND 恒为弱证据——模式库完备性不进证据护栏依赖；
 * 版本指纹随库内容变化，NOT_FOUND 输出可追溯「查无记录」出自哪个版本的库。</p>
 *
 * <p>ReDoS 防线：正则条目装载期预编译（非法即拒绝）+ 模式长度帽 200 + 文件条目帽 256 +
 * 检索期墙钟 deadline（见 ArchiveSearchTools 调用侧）。</p>
 */
@Slf4j
public final class SecurityConfigPatternLibrary {

    /** 单条模式长度帽（子串/正则同限——正则越长回溯风险越高）。 */
    public static final int MAX_PATTERN_LENGTH = 200;
    /** 项目级增量文件条目帽。 */
    public static final int MAX_OVERRIDE_ENTRIES = 256;
    /** 正则扫描墙钟帽（毫秒）。 */
    public static final long REGEX_SCAN_DEADLINE_MILLIS = 5_000L;

    /** 模式条目：pattern 文本 + 匹配方式 + 是否注册类（截断豁免，见类注释）。 */
    public static final class Entry {
        private final String pattern;
        private final boolean regex;
        private final boolean registration;
        private final boolean override;

        Entry(String pattern, boolean regex, boolean registration, boolean override) {
            this.pattern = pattern;
            this.regex = regex;
            this.registration = registration;
            this.override = override;
        }

        public String pattern() {
            return pattern;
        }

        public boolean isRegex() {
            return regex;
        }

        /** 注册类模式（addInterceptor/@WebFilter 等）——命中即鉴权注册事实，不参与全局截断。 */
        public boolean isRegistration() {
            return registration;
        }

        public boolean isOverride() {
            return override;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Entry)) {
                return false;
            }
            Entry other = (Entry) o;
            return regex == other.regex && registration == other.registration
                    && override == other.override
                    && (pattern == null ? other.pattern == null : pattern.equals(other.pattern));
        }

        @Override
        public int hashCode() {
            int result = pattern == null ? 0 : pattern.hashCode();
            result = 31 * result + (regex ? 1 : 0);
            result = 31 * result + (registration ? 1 : 0);
            result = 31 * result + (override ? 1 : 0);
            return result;
        }
    }

    /** 注册类模式集合：命中即「鉴权注册」事实，精确制导优先于撒网。 */
    private static final List<String> REGISTRATION_KINDS = Arrays.asList(
            "addInterceptor", "@WebFilter", "security-constraint", "SaInterceptor");

    private static final String REGEX_PREFIX = "regex:";

    private final List<Entry> entries;

    private SecurityConfigPatternLibrary(List<Entry> entries) {
        this.entries = Collections.unmodifiableList(entries);
    }

    /** 内置默认层（31 条 = 原 26 条语义平移 + SecurityFilterChain/authorizeHttpRequests/sa-token/Shiro 补充）。 */
    public static SecurityConfigPatternLibrary builtin() {
        return new SecurityConfigPatternLibrary(buildBuiltinEntries());
    }

    /** 双层合并：内置 + 项目级增量（同文本去重，增量标记 override=true）。 */
    public static SecurityConfigPatternLibrary merge(SecurityConfigPatternLibrary base, List<Entry> overrides) {
        if (overrides == null || overrides.isEmpty()) {
            return base != null ? base : builtin();
        }
        Map<String, Entry> merged = new LinkedHashMap<String, Entry>();
        if (base != null) {
            for (Entry e : base.entries) {
                merged.put(e.pattern, e);
            }
        }
        int added = 0;
        for (Entry o : overrides) {
            if (o == null || o.pattern == null || merged.containsKey(o.pattern)) {
                continue;
            }
            merged.put(o.pattern, o);
            added++;
        }
        if (added == 0) {
            return base != null ? base : builtin();
        }
        List<Entry> all = new ArrayList<Entry>(merged.values());
        log.info("安全配置模式库合并：内置 {} 条 + 项目级增量 {} 条（去重后共 {} 条）",
                base != null ? base.entries.size() : 0, added, all.size());
        return new SecurityConfigPatternLibrary(all);
    }

    public List<Entry> entries() {
        return entries;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof SecurityConfigPatternLibrary)) {
            return false;
        }
        return entries.equals(((SecurityConfigPatternLibrary) o).entries);
    }

    @Override
    public int hashCode() {
        return entries.hashCode();
    }

    public List<String> substringPatterns() {
        List<String> tokens = new ArrayList<String>();
        for (Entry e : entries) {
            if (!e.regex) {
                tokens.add(e.pattern);
            }
        }
        return tokens;
    }

    /** 预编译正则条目（非法条目装载期已拒绝，此处理论恒成功；防御性再滤一次）。 */
    public List<Pattern> compiledRegexPatterns() {
        List<Pattern> compiled = new ArrayList<Pattern>();
        for (Entry e : entries) {
            if (!e.regex) {
                continue;
            }
            try {
                compiled.add(Pattern.compile(e.pattern));
            } catch (PatternSyntaxException rejected) {
                log.warn("安全配置模式库正则条目非法（跳过）: {}", e.pattern);
            }
        }
        return compiled;
    }

    public boolean isRegistrationKind(String pattern) {
        for (String kind : REGISTRATION_KINDS) {
            if (kind.equals(pattern)) {
                return true;
            }
        }
        return false;
    }

    /** 版本指纹：builtin-{内置数}+ovr-{增量数}/{内容散列 8 hex}——NOT_FOUND 证据可追溯锚点。 */
    public String version() {
        int builtinCount = 0;
        int overrideCount = 0;
        StringBuilder fingerprint = new StringBuilder();
        for (Entry e : entries) {
            if (e.override) {
                overrideCount++;
            } else {
                builtinCount++;
            }
            fingerprint.append(e.pattern).append(e.regex ? 'R' : 'S').append('|');
        }
        return "builtin-" + builtinCount + "+ovr-" + overrideCount + "/" + fnvHash8(fingerprint.toString());
    }

    /**
     * 项目级增量文件解析：每行一条，空行与 # 注释跳过；regex: 前缀=正则条目；
     * 行内尾部 " #" 后缀作说明忽略；长度/条目帽与非法正则装载期拒绝（拒绝即跳过并告警，不炸批次）。
     */
    public static List<Entry> loadOverrides(Path patternsFile) {
        if (patternsFile == null || !Files.isRegularFile(patternsFile)) {
            return Collections.emptyList();
        }
        List<String> lines;
        try {
            lines = Files.readAllLines(patternsFile, StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.warn("安全配置模式库增量文件读取失败（忽略，回落内置层）: {} - {}",
                    patternsFile, e.getMessage());
            return Collections.emptyList();
        }
        List<Entry> overrides = new ArrayList<Entry>();
        for (String raw : lines) {
            if (overrides.size() >= MAX_OVERRIDE_ENTRIES) {
                log.warn("安全配置模式库增量超条目帽 {}（截断）: {}", MAX_OVERRIDE_ENTRIES, patternsFile);
                break;
            }
            String line = stripTrailingComment(raw == null ? "" : raw.trim());
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            boolean regex = line.startsWith(REGEX_PREFIX);
            String pattern = regex ? line.substring(REGEX_PREFIX.length()).trim() : line;
            if (pattern.isEmpty() || pattern.length() > MAX_PATTERN_LENGTH) {
                log.warn("安全配置模式库增量条目长度非法（跳过）: {}", pattern.length() > MAX_PATTERN_LENGTH
                        ? pattern.substring(0, 40) + "…" : "(空)");
                continue;
            }
            if (regex) {
                try {
                    Pattern.compile(pattern);
                } catch (PatternSyntaxException rejected) {
                    log.warn("安全配置模式库增量正则非法（跳过）: {} - {}", pattern, rejected.getDescription());
                    continue;
                }
            }
            overrides.add(new Entry(pattern, regex, false, true));
        }
        return overrides;
    }

    private static String stripTrailingComment(String line) {
        int idx = line.indexOf(" #");
        return idx >= 0 ? line.substring(0, idx).trim() : line;
    }

    private static List<Entry> buildBuiltinEntries() {
        List<String> substrings = Arrays.asList(
                // ── 原 33 条语义平移（2026-10-30 TODO-191 PR-C 快照）──
                "SecurityConfig", "WebSecurityConfigurerAdapter", "EnableWebSecurity",
                "WebMvcConfigurer", "addInterceptor", "HandlerInterceptor",
                "OncePerRequestFilter", "implements Filter", "extends Filter", "@WebFilter",
                "security-constraint", "login-config", "auth-constraint",
                "PreAuthorize", "Secured", "RolesAllowed", "permitAll", "authenticated()",
                "sa-token", "StpUtil.checkPermission", "JwtFilter", "TokenFilter", "AuthFilter",
                "spring-boot-starter-security", "shiro-spring", "jwt",
                // ── PR-B 补充：现代 Spring Security lambda DSL / sa-token 路由拦截 / Shiro 配置 ──
                "SecurityFilterChain", "authorizeHttpRequests",
                "SaInterceptor", "SaTokenConfig", "ShiroFilterFactoryBean");
        List<Entry> entries = new ArrayList<Entry>(substrings.size());
        for (String s : substrings) {
            entries.add(new Entry(s, false, REGISTRATION_KINDS.contains(s), false));
        }
        return entries;
    }

    /** FNV-1a 32 位稳定散列（版本指纹用——无需密码学强度，需跨版本稳定）。 */
    private static String fnvHash8(String input) {
        int hash = 0x811c9dc5;
        for (int i = 0; i < input.length(); i++) {
            hash ^= input.charAt(i);
            hash *= 0x01000193;
        }
        return String.format("%08x", hash);
    }
}
