package com.audit.repository;

/**
 * Shared SQL fragments for dashboard aggregation queries (MySQL).
 */
public final class DashboardQuerySupport {

    private DashboardQuerySupport() {
    }

    /** Excludes placeholders and false-positive dispositions from risk metrics. */
    public static final String REAL_VULN_FILTER =
            "(v.name IS NULL OR v.name <> '无漏洞记录') "
                    + "AND (v.type IS NULL OR v.type <> '无漏洞') "
                    + "AND (v.close_reason_type IS NULL OR LOWER(v.close_reason_type) <> 'non_vulnerability') "
                    + "AND (v.fix_status IS NULL OR v.fix_status <> '非漏洞')";

    /** JPQL equivalent used by Spring Data repository annotations. */
    public static final String JPQL_REAL_VULN_FILTER =
            "AND (v.name IS NULL OR v.name <> '无漏洞记录') "
                    + "AND (v.type IS NULL OR v.type <> '无漏洞') "
                    + "AND (v.closeReasonType IS NULL OR LOWER(v.closeReasonType) <> 'non_vulnerability') "
                    + "AND (v.fixStatus IS NULL OR v.fixStatus <> '非漏洞') ";

    /**
     * Monitoring analysis is included like other discovery types.
     * Blank / IP-like system names are normalized to {@link #UNCLAIMED_SYSTEM_LABEL} in aggregations.
     * Kept as an empty fragment so existing SQL concatenations remain valid.
     */
    public static final String DASHBOARD_MONITORING_SYSTEM_FILTER = "";

    /** JPQL equivalent — intentionally empty; see {@link #DASHBOARD_MONITORING_SYSTEM_FILTER}. */
    public static final String JPQL_DASHBOARD_MONITORING_SYSTEM_FILTER = "";

    /** Display label for vulnerabilities that have not been claimed to a system. */
    public static final String UNCLAIMED_SYSTEM_LABEL = "未认领";

    /** JPQL expression that maps blank system names to {@link #UNCLAIMED_SYSTEM_LABEL}. */
    public static final String JPQL_SYSTEM_NAME_OR_UNCLAIMED =
            "COALESCE(NULLIF(TRIM(v.systemName), ''), '" + UNCLAIMED_SYSTEM_LABEL + "')";

    /** Dashboard-only effective vulnerability filters. */
    public static final String DASHBOARD_REAL_VULN_FILTER =
            REAL_VULN_FILTER + DASHBOARD_MONITORING_SYSTEM_FILTER;

    /** JPQL equivalent of {@link #DASHBOARD_REAL_VULN_FILTER}. */
    public static final String JPQL_DASHBOARD_REAL_VULN_FILTER =
            JPQL_REAL_VULN_FILTER + JPQL_DASHBOARD_MONITORING_SYSTEM_FILTER;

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
