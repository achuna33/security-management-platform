package com.codeaudit.code_audit_backend.controller;

import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * AI 审计日志查询的排序白名单与分页钳制（/api/system/ai-logs 与项目级日志端点共用）。
 * sortBy 白名单外回退 createdAt——Sort.by 的属性路径原样透传有注入风险，非法值不报错以保持既有客户端兼容。
 */
final class AiAuditLogQueryUtils {

    private static final Set<String> SORT_FIELDS = new HashSet<>(Arrays.asList(
            "createdAt", "eventType", "status", "durationMs"));

    private AiAuditLogQueryUtils() {
    }

    static PageRequest pageable(int page, int size, String sortBy, String sortDir) {
        String safeSortBy = SORT_FIELDS.contains(sortBy) ? sortBy : "createdAt";
        Sort sort = "asc".equalsIgnoreCase(sortDir)
                ? Sort.by(safeSortBy).ascending()
                : Sort.by(safeSortBy).descending();
        int safeSize = Math.min(Math.max(size, 1), 200);
        return PageRequest.of(Math.max(page, 0), safeSize, sort);
    }
}
