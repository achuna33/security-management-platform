package com.codeaudit.code_audit_backend.utils;

import java.util.Locale;

public final class XmlSqlScanDecider {

    private static final String[] SQL_XML_HINTS = {
            "<mapper", "<select", "<insert", "<update", "<delete", "<sql"
    };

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
        String normalizedPath = normalize(filePath);
        if (containsIgnoreCase(code, "<mapper") || containsIgnoreCase(code, "<!doctype mapper")) {
            return true;
        }
        if ((normalizedPath.contains("mapper") || normalizedPath.contains("mybatis"))
                && containsAnyIgnoreCase(code, SQL_XML_HINTS)) {
            return true;
        }
        return false;
    }

    public static boolean isConfigurationXml(String filePath, String code) {
        String normalizedPath = normalize(filePath);
        if (!normalizedPath.endsWith(".xml")) {
            return false;
        }
        if (isLikelySqlMapperXml(filePath, code)) {
            return false;
        }
        String fileName = normalizedPath;
        int slash = fileName.lastIndexOf('/');
        if (slash >= 0) {
            fileName = fileName.substring(slash + 1);
        }
        if (containsAny(fileName, CONFIG_XML_FILENAME_HINTS)
                || fileName.startsWith("applicationcontext-")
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
