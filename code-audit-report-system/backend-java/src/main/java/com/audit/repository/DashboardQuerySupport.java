package com.audit.repository;

/**
 * Shared SQL fragments for dashboard aggregation queries (MySQL).
 */
public final class DashboardQuerySupport {

    private DashboardQuerySupport() {
    }

    /** Excludes placeholder rows that are not real vulnerabilities. */
    public static final String REAL_VULN_FILTER =
            "(v.name IS NULL OR v.name <> '无漏洞记录') "
                    + "AND (v.type IS NULL OR v.type <> '无漏洞')";

    /** Matches no-vulnerability placeholder rows. */
    public static final String NO_VULN_PLACEHOLDER_FILTER =
            "v.name = '无漏洞记录' OR v.type = '无漏洞'";

    /**
     * Parses {@code due_date} string into a DATE. Supports yyyy-MM-dd, yyyy/MM/dd, and Chinese format.
     */
    public static final String PARSE_DUE_DATE =
            "CASE "
                    + "WHEN v.due_date REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' "
                    + "THEN STR_TO_DATE(v.due_date, '%Y-%m-%d') "
                    + "WHEN v.due_date REGEXP '^[0-9]{4}/[0-9]{2}/[0-9]{2}$' "
                    + "THEN STR_TO_DATE(v.due_date, '%Y/%m/%d') "
                    + "WHEN v.due_date REGEXP '^[0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日$' "
                    + "THEN STR_TO_DATE(CONCAT("
                    + "SUBSTRING(v.due_date, 1, 4), '-', "
                    + "LPAD(SUBSTRING_INDEX(SUBSTRING_INDEX(v.due_date, '月', 1), '年', -1), 2, '0'), '-', "
                    + "LPAD(SUBSTRING_INDEX(SUBSTRING_INDEX(v.due_date, '日', 1), '月', -1), 2, '0')), '%Y-%m-%d') "
                    + "ELSE NULL END";

    /**
     * Parses {@code discovery_date} string into a DATE (same formats as due_date).
     */
    public static final String PARSE_DISCOVERY_DATE =
            "CASE "
                    + "WHEN v.discovery_date REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' "
                    + "THEN STR_TO_DATE(v.discovery_date, '%Y-%m-%d') "
                    + "WHEN v.discovery_date REGEXP '^[0-9]{4}/[0-9]{2}/[0-9]{2}$' "
                    + "THEN STR_TO_DATE(v.discovery_date, '%Y/%m/%d') "
                    + "WHEN v.discovery_date REGEXP '^[0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日$' "
                    + "THEN STR_TO_DATE(CONCAT("
                    + "SUBSTRING(v.discovery_date, 1, 4), '-', "
                    + "LPAD(SUBSTRING_INDEX(SUBSTRING_INDEX(v.discovery_date, '月', 1), '年', -1), 2, '0'), '-', "
                    + "LPAD(SUBSTRING_INDEX(SUBSTRING_INDEX(v.discovery_date, '日', 1), '月', -1), 2, '0')), '%Y-%m-%d') "
                    + "ELSE NULL END";
}
