package com.codeaudit.code_audit_backend.utils;

import java.util.Locale;
import java.util.regex.Pattern;

public final class XmlSqlScanDecider {

    private static final String[] SQL_XML_HINTS = {
            "<mapper", "<select", "<insert", "<update", "<delete", "<sql"
    };

    /**
     * 标签名后必须紧跟空白、'>' 或 '/'，避免 `<mappers>`、`<sqlMapConfig>` 这类
     * 容器/配置标签被前缀匹配误认成 Mapper 语句元素。
     */
    private static final Pattern MAPPER_ELEMENT_PATTERN =
            Pattern.compile("<mapper[\\s/>]", Pattern.CASE_INSENSITIVE);
    private static final Pattern MAPPER_DOCTYPE_PATTERN =
            Pattern.compile("<!doctype\\s+mapper[\\s>]", Pattern.CASE_INSENSITIVE);
    private static final Pattern SQL_STATEMENT_ELEMENT_PATTERN =
            Pattern.compile("<(?:select|insert|update|delete|sql)[\\s/>]", Pattern.CASE_INSENSITIVE);
    /**
     * MyBatis 全局配置文件（mybatis-config.xml）的根元素。配置文件内部的
     * `<mappers>/<mapper resource=.../>` 只是注册 Mapper，不代表当前文件是 Mapper SQL。
     */
    private static final Pattern CONFIGURATION_ROOT_PATTERN =
            Pattern.compile("<configuration[\\s/>]", Pattern.CASE_INSENSITIVE);

    private static final String[] CONFIG_XML_FILENAME_HINTS = {
            "pom.xml", "applicationcontext.xml", "application-context.xml", "beans.xml",
            "web.xml", "mybatis-config.xml", "spring-context.xml", "spring-mvc.xml",
            "dispatcher-servlet.xml", "struts.xml", "ehcache.xml", "log4j.xml", "logback.xml"
    };

    private static final String[] CONFIG_XML_CONTENT_HINTS = {
            "<beans", "<bean ", "<web-app", "<context:", "<mvc:", "<tx:", "<aop:", "<jee:",
            "<util:", "<task:", "<cache:", "<dubbo:", "<shiro", "<camelcontext", "<configuration"
    };

    private XmlSqlScanDecider() {
    }

    public static boolean isLikelySqlMapperXml(String filePath, String code) {
        if (code == null || code.isEmpty()) {
            return false;
        }
        if (CONFIGURATION_ROOT_PATTERN.matcher(code).find()) {
            return false;
        }
        if (MAPPER_ELEMENT_PATTERN.matcher(code).find()
                || MAPPER_DOCTYPE_PATTERN.matcher(code).find()) {
            return true;
        }
        String normalizedPath = normalize(filePath);
        if ((normalizedPath.contains("mapper") || normalizedPath.contains("mybatis"))
                && SQL_STATEMENT_ELEMENT_PATTERN.matcher(code).find()) {
            return true;
        }
        return false;
    }

    public static boolean isConfigurationXml(String filePath, String code) {
        String normalizedPath = normalize(filePath);
        if (!normalizedPath.endsWith(".xml")) {
            return false;
        }
        String fileName = normalizedPath;
        int slash = fileName.lastIndexOf('/');
        if (slash >= 0) {
            fileName = fileName.substring(slash + 1);
        }
        // 明确的配置文件名优先于内容启发：mybatis-config.xml 内的 `<mapper resource=.../>`
        // 不应把它误判成 Mapper SQL 文件
        if (containsAny(fileName, CONFIG_XML_FILENAME_HINTS)) {
            return true;
        }
        if (isLikelySqlMapperXml(filePath, code)) {
            return false;
        }
        if (fileName.startsWith("applicationcontext-")
                || fileName.startsWith("application-context-")
                || fileName.startsWith("spring-")
                || fileName.endsWith("-context.xml")
                || fileName.endsWith("-servlet.xml")) {
            return true;
        }
        return containsAnyIgnoreCase(code, CONFIG_XML_CONTENT_HINTS);
    }

    private static boolean containsAny(String text, String[] hints) {
        if (text == null || hints == null) {
            return false;
        }
        for (String hint : hints) {
            if (hint != null && text.contains(hint)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAnyIgnoreCase(String text, String[] hints) {
        if (text == null || hints == null) {
            return false;
        }
        for (String hint : hints) {
            if (hint != null && containsIgnoreCase(text, hint)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Performs a bounded-memory case-insensitive search without creating a
     * second lower-case copy of the complete source document.
     */
    private static boolean containsIgnoreCase(String text, String needle) {
        if (text == null || needle == null || needle.isEmpty() || text.length() < needle.length()) {
            return false;
        }
        int max = text.length() - needle.length();
        for (int start = 0; start <= max; start++) {
            int offset = 0;
            while (offset < needle.length()
                    && Character.toLowerCase(text.charAt(start + offset))
                    == Character.toLowerCase(needle.charAt(offset))) {
                offset++;
            }
            if (offset == needle.length()) {
                return true;
            }
        }
        return false;
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().replace('\\', '/').toLowerCase(Locale.ROOT);
    }
}
