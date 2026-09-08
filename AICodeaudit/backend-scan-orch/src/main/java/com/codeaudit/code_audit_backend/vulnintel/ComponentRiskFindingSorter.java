package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Comparator;
import java.util.List;

/**
 * 组件漏洞搜索结果按发布时间倒序（最新在前）。
 */
public final class ComponentRiskFindingSorter {

    private ComponentRiskFindingSorter() {
    }

    public static void sortByPublishedDesc(List<ComponentRiskFindingDTO> findings) {
        if (findings == null || findings.size() <= 1) {
            return;
        }
        findings.sort(new Comparator<ComponentRiskFindingDTO>() {
            @Override
            public int compare(ComponentRiskFindingDTO a, ComponentRiskFindingDTO b) {
                Instant pa = parsePublished(a);
                Instant pb = parsePublished(b);
                if (pa == null && pb == null) {
                    return nullSafe(a.getVulnId()).compareTo(nullSafe(b.getVulnId()));
                }
                if (pa == null) {
                    return 1;
                }
                if (pb == null) {
                    return -1;
                }
                int cmp = pb.compareTo(pa);
                return cmp != 0 ? cmp : nullSafe(a.getVulnId()).compareTo(nullSafe(b.getVulnId()));
            }
        });
    }

    static Instant parsePublished(ComponentRiskFindingDTO finding) {
        return parsePublished(finding != null ? finding.getPublished() : null);
    }

    static Instant parsePublished(String published) {
        if (published == null || published.trim().isEmpty()) {
            return null;
        }
        String value = published.trim();
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException ignored) {
            // continue
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException ignored) {
            // continue
        }
        try {
            return LocalDateTime.parse(value).toInstant(java.time.ZoneOffset.UTC);
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private static String nullSafe(String value) {
        return value != null ? value : "";
    }
}
