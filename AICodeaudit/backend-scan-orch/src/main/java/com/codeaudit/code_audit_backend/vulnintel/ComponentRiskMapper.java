package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;

import java.util.ArrayList;
import java.util.List;

/**
 * 本地库条目与 API DTO 之间的转换。
 */
public final class ComponentRiskMapper {

    private ComponentRiskMapper() {
    }

    public static ComponentRiskFindingDTO toFindingDto(FindingSnapshot snap) {
        ComponentRiskFindingDTO dto = new ComponentRiskFindingDTO();
        dto.setEcosystem(snap.ecosystem);
        dto.setPackageName(snap.packageName);
        dto.setVulnId(snap.vulnId);
        dto.setSeverity(snap.severity);
        dto.setSummary(snap.summary);
        dto.setPublished(snap.published);
        dto.setDetailsUrl(snap.detailsUrl);
        dto.setCvssScore(snap.cvssScore);
        dto.setCveIds(new ArrayList<String>(snap.cveIds));
        dto.setAffectedVersions(new ArrayList<String>(snap.affectedVersions));
        return dto;
    }

    public static class FindingSnapshot {
        public String ecosystem;
        public String packageName;
        public String vulnId;
        public String severity;
        public String summary;
        public String published;
        public String detailsUrl;
        public Double cvssScore;
        public List<String> cveIds = new ArrayList<String>();
        public List<String> affectedVersions = new ArrayList<String>();
    }
}
