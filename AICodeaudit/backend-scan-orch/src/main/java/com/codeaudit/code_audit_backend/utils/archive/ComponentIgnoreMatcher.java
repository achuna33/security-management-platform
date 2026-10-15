package com.codeaudit.code_audit_backend.utils.archive;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 组件忽略名单换算/匹配器：把多语言组件标识换算为两类规则并统一匹配制品内条目路径——
 * ① 目录前缀：NPM→node_modules/{name}/、GO→vendor/{module}/、COMPOSER→vendor/{v}/{n}/（ANY 生成 npm+vendor 两套）；
 * ② jar 名主干：MAVEN/ANY→artifactId，匹配条目路径中的归档文件名（{artifact}.jar 精确或 {artifact}-版本…）。
 * 覆盖嵌套路径（node_modules/a/node_modules/b/…、libs/foo.jar!/com/x/Y.class）。
 */
public final class ComponentIgnoreMatcher {

    private static final String[] ARCHIVE_EXTENSIONS = {".jar", ".war", ".ear"};

    private final List<String> directoryPrefixes;
    private final Set<String> jarStems;

    private ComponentIgnoreMatcher(List<String> directoryPrefixes, Set<String> jarStems) {
        this.directoryPrefixes = Collections.unmodifiableList(directoryPrefixes);
        this.jarStems = Collections.unmodifiableSet(jarStems);
    }

    public static ComponentIgnoreMatcher empty() {
        return new ComponentIgnoreMatcher(
                Collections.<String>emptyList(), Collections.<String>emptySet());
    }

    /**
     * 名单规则视图（工具层不依赖持久化实体，由调用方从 ComponentIgnoreRule 转换）。
     */
    public static final class RuleEntry {
        public final String ecosystem;
        public final String componentName;

        public RuleEntry(String ecosystem, String componentName) {
            this.ecosystem = ecosystem;
            this.componentName = componentName;
        }
    }

    public static RuleEntry entry(String ecosystem, String componentName) {
        return new RuleEntry(ecosystem, componentName);
    }

    /** 名单规则 → 匹配规则；禁用条目由调用方过滤。 */
    public static ComponentIgnoreMatcher fromRules(List<RuleEntry> rules) {
        if (rules == null || rules.isEmpty()) {
            return empty();
        }
        List<String> prefixes = new ArrayList<String>();
        Set<String> stems = new LinkedHashSet<String>();
        for (RuleEntry rule : rules) {
            if (rule == null || !StringUtils.hasText(rule.componentName)) {
                continue;
            }
            String name = rule.componentName.trim();
            String ecosystem = rule.ecosystem != null
                    ? rule.ecosystem.trim().toUpperCase(Locale.ROOT) : "";
            if ("NPM".equals(ecosystem)) {
                prefixes.add("node_modules/" + name + "/");
            } else if ("GO".equals(ecosystem) || "COMPOSER".equals(ecosystem)) {
                prefixes.add("vendor/" + name + "/");
            } else if ("MAVEN".equals(ecosystem)) {
                stems.add(mavenArtifactIdOf(name));
            } else { // ANY：目录 + jar 双路
                prefixes.add("node_modules/" + name + "/");
                prefixes.add("vendor/" + name + "/");
                stems.add(name);
            }
        }
        return new ComponentIgnoreMatcher(prefixes, stems);
    }

    /** 条目路径是否命中忽略名单（目录前缀或归档文件名主干任一命中）。 */
    public boolean matches(String path) {
        if (!StringUtils.hasText(path) || isEmpty()) {
            return false;
        }
        String normalized = path.replace('\\', '/');
        for (String prefix : directoryPrefixes) {
            if (normalized.startsWith(prefix) || normalized.contains("/" + prefix)
                    || normalized.contains("!" + prefix)) {
                return true;
            }
        }
        if (!jarStems.isEmpty()) {
            String jarName = archiveFileNameOf(normalized);
            if (jarName != null) {
                for (String stem : jarStems) {
                    if (jarNameMatchesStem(jarName, stem)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** 目录前缀规则（可并入黑名单前缀机制）。 */
    public List<String> directoryPrefixes() {
        return directoryPrefixes;
    }

    /** jar 名主干规则（Maven artifactId 集合）。 */
    public Set<String> jarStems() {
        return jarStems;
    }

    public boolean isEmpty() {
        return directoryPrefixes.isEmpty() && jarStems.isEmpty();
    }

    /** 规则摘要（排序、稳定），供扫描指纹收录——名单变化触发全量重扫。 */
    public String digestSummary() {
        List<String> prefixes = new ArrayList<String>(directoryPrefixes);
        List<String> stems = new ArrayList<String>(jarStems);
        Collections.sort(prefixes);
        Collections.sort(stems);
        return "p:" + String.join(",", prefixes) + "|j:" + String.join(",", stems);
    }

    /** Maven 条目可写 group:artifactId，匹配按 artifactId（jar 文件名不含 group）。 */
    static String mavenArtifactIdOf(String componentName) {
        int colon = componentName.lastIndexOf(':');
        return colon >= 0 && colon < componentName.length() - 1
                ? componentName.substring(colon + 1) : componentName;
    }

    /** 提取路径中的归档文件名：嵌套条目取首个 ! 前段的文件名；普通条目取文件名本身；非归档返回 null。 */
    static String archiveFileNameOf(String normalizedPath) {
        String head = normalizedPath.contains("!")
                ? normalizedPath.substring(0, normalizedPath.indexOf('!')) : normalizedPath;
        int slash = head.lastIndexOf('/');
        String fileName = slash >= 0 ? head.substring(slash + 1) : head;
        String lower = fileName.toLowerCase(Locale.ROOT);
        for (String ext : ARCHIVE_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return fileName;
            }
        }
        return null;
    }

    /** {stem}.jar 精确，或 {stem}-<数字开头版本>…（防 spring-core-extensions.jar 误伤）。 */
    static boolean jarNameMatchesStem(String jarFileName, String stem) {
        if (!StringUtils.hasText(jarFileName) || !StringUtils.hasText(stem)) {
            return false;
        }
        String lower = jarFileName.toLowerCase(Locale.ROOT);
        String lowerStem = stem.toLowerCase(Locale.ROOT);
        for (String ext : ARCHIVE_EXTENSIONS) {
            if (lower.equals(lowerStem + ext)) {
                return true;
            }
            if (lower.startsWith(lowerStem + "-") && lower.endsWith(ext)) {
                String middle = lower.substring(lowerStem.length() + 1, lower.length() - ext.length());
                if (!middle.isEmpty() && Character.isDigit(middle.charAt(0))) {
                    return true;
                }
            }
        }
        return false;
    }
}
