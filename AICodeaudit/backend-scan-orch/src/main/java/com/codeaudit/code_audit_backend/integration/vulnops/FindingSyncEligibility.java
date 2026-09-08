package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 判定台账项是否应同步到漏洞运营平台。
 * 支持 SAST、SCA 与 Security Agent finding；默认仅同步 status=confirmed 的项。
 */
public final class FindingSyncEligibility {

    public static final Set<String> DEFAULT_SYNC_STATUSES =
            Collections.singleton(FindingStatus.CONFIRMED.getValue());

    public static final Set<String> ALL_SYNCABLE_STATUSES =
            Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
                    FindingStatus.OPEN.getValue(),
                    FindingStatus.CONFIRMED.getValue(),
                    FindingStatus.FALSE_POSITIVE.getValue(),
                    FindingStatus.FIXED.getValue(),
                    FindingStatus.IGNORED.getValue(),
                    FindingStatus.RISK_ACCEPTED.getValue()
            )));

    public static final Set<String> SYNCABLE_KINDS =
            Collections.unmodifiableSet(new java.util.HashSet<>(Arrays.asList("sast", "sca", "agent")));

    private FindingSyncEligibility() {
    }

    public static Set<String> parseStatuses(String csv) {
        if (!StringUtils.hasText(csv)) {
            return DEFAULT_SYNC_STATUSES;
        }
        Set<String> parsed = Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(StringUtils::hasText)
                .map(s -> s.toLowerCase(Locale.ROOT))
                .filter(FindingStatus::isValid)
                .collect(Collectors.toSet());
        return parsed.isEmpty() ? DEFAULT_SYNC_STATUSES : parsed;
    }

    public static boolean isEligible(ProjectFinding finding, Set<String> allowedStatuses) {
        if (finding == null || allowedStatuses == null || allowedStatuses.isEmpty()) {
            return false;
        }
        if (!isSyncableKind(finding.getKind())) {
            return false;
        }
        if (!StringUtils.hasText(finding.getStatus())) {
            return false;
        }
        return allowedStatuses.contains(finding.getStatus().trim().toLowerCase(Locale.ROOT));
    }

    public static boolean isSyncableKind(String kind) {
        if (!StringUtils.hasText(kind)) {
            return false;
        }
        return SYNCABLE_KINDS.contains(kind.trim().toLowerCase(Locale.ROOT));
    }
}
