package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.dto.ComponentRiskPackageDTO;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
@Slf4j
public class VulnIntelQueryService {

    private static final int MAX_FINDINGS = 100;
    private static final int MAX_PACKAGES = 12;
    private static final Pattern CVE_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d+$", Pattern.CASE_INSENSITIVE);
    private static final int MIN_FULLTEXT_KEYWORD_LEN = 3;

    private final VulnIntelEntryRepository entryRepository;
    private final ScaRuntimeConfig scaRuntimeConfig;
    private volatile Boolean packageFullTextAvailable;

    public boolean isEnabled() {
        return scaRuntimeConfig.isVulnIntelEnabled();
    }

    public long totalEntries() {
        return entryRepository.count();
    }

    public long countByEcosystem(String ecosystem) {
        return entryRepository.countByEcosystem(ecosystem);
    }

    /** O(1) 探测，避免每次搜索 COUNT 全表 */
    public boolean hasLocalData() {
        return scaRuntimeConfig.isVulnIntelEnabled() && entryRepository.hasAnyEntry();
    }

    public LocalSearchResult searchLocal(String keyword, String ecosystem) {
        LocalSearchResult result = new LocalSearchResult();
        if (!scaRuntimeConfig.isVulnIntelEnabled() || !StringUtils.hasText(keyword)) {
            return result;
        }
        String trimmed = keyword.trim();
        List<VulnIntelPackageRef> packages = resolveMatchingPackages(trimmed, ecosystem);
        if (packages.isEmpty()) {
            return result;
        }
        if (packages.size() >= MAX_PACKAGES) {
            result.packagesTruncated = true;
        }
        List<VulnIntelEntry> entries = fetchEntriesForPackages(packages, ecosystem, MAX_FINDINGS);
        if (entries.size() >= MAX_FINDINGS) {
            result.findingsTruncated = true;
        }
        return buildSearchResult(entries, packages, result);
    }

    /**
     * 按精确包坐标查询本地情报库（项目 SCA 批量匹配用）。
     */
    public List<ComponentRiskFindingDTO> lookupPackageFindings(String ecosystem, String packageName) {
        List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
        if (!scaRuntimeConfig.isVulnIntelEnabled() || !StringUtils.hasText(packageName)) {
            return findings;
        }
        String eco = ecosystem != null ? ecosystem : "Maven";
        List<String> names = new ArrayList<String>();
        names.add(packageName.trim());
        List<VulnIntelEntry> entries = entryRepository.findByEcosystemAndPackageNameInOrderByPublishedDesc(
                eco, names, PageRequest.of(0, MAX_FINDINGS));
        Map<String, ComponentRiskFindingDTO> deduped = new LinkedHashMap<String, ComponentRiskFindingDTO>();
        for (VulnIntelEntry entry : entries) {
            String key = entry.getEcosystem() + "|" + entry.getPackageName() + "|" + entry.getOsvId();
            if (!deduped.containsKey(key)) {
                ComponentRiskFindingDTO dto = ComponentRiskMapper.toFindingDto(
                        OsvVulnJsonMapper.toFindingSnapshot(entry));
                dto.setIntelEntryId(entry.getId());
                deduped.put(key, dto);
            }
        }
        findings.addAll(deduped.values());
        ComponentRiskFindingSorter.sortByPublishedDesc(findings);
        return findings;
    }

    public LocalSearchResult searchLocalByVulnId(String vulnIdQuery, String ecosystem) {
        LocalSearchResult result = new LocalSearchResult();
        if (!scaRuntimeConfig.isVulnIntelEnabled() || !StringUtils.hasText(vulnIdQuery)) {
            return result;
        }
        String trimmed = vulnIdQuery.trim();
        Map<Long, VulnIntelEntry> merged = new LinkedHashMap<Long, VulnIntelEntry>();

        for (VulnIntelEntry entry : entryRepository.findByOsvIdIgnoreCase(trimmed)) {
            merged.put(entry.getId(), entry);
        }
        String cveId = normalizeCveId(trimmed);
        if (cveId != null) {
            for (VulnIntelEntry entry : entryRepository.findByPrimaryCve(cveId)) {
                merged.put(entry.getId(), entry);
            }
            if (merged.isEmpty()) {
                for (VulnIntelEntry entry : entryRepository.findByCveIdMatch(cveId)) {
                    merged.put(entry.getId(), entry);
                }
            }
        }

        List<VulnIntelEntry> entries = new ArrayList<VulnIntelEntry>(merged.values());
        if (!"all".equals(ecosystem)) {
            List<VulnIntelEntry> filtered = new ArrayList<VulnIntelEntry>();
            for (VulnIntelEntry entry : entries) {
                if (ecosystem.equals(entry.getEcosystem())) {
                    filtered.add(entry);
                }
            }
            entries = filtered;
        }
        entries = sortAndTrimEntries(entries);
        if (entries.size() >= MAX_FINDINGS) {
            result.findingsTruncated = true;
        }
        return buildSearchResult(entries, null, result);
    }

    public static String normalizeCveId(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        if (CVE_PATTERN.matcher(normalized).matches()) {
            return normalized;
        }
        return null;
    }

    private List<VulnIntelPackageRef> resolveMatchingPackages(String keyword, String ecosystem) {
        LinkedHashMap<String, VulnIntelPackageRef> found = new LinkedHashMap<String, VulnIntelPackageRef>();
        mergePackageRows(found, entryRepository.findDistinctPackagesByPrefix(ecosystem, keyword, MAX_PACKAGES));
        if (found.size() < MAX_PACKAGES
                && keyword.length() >= MIN_FULLTEXT_KEYWORD_LEN
                && isPackageFullTextAvailable()) {
            try {
                String fullTextKeyword = toFullTextBooleanQuery(keyword);
                mergePackageRows(found,
                        entryRepository.findDistinctPackagesByFullText(ecosystem, fullTextKeyword,
                                MAX_PACKAGES - found.size()));
            } catch (Exception ex) {
                if (isMissingFullTextIndexError(ex)) {
                    packageFullTextAvailable = Boolean.FALSE;
                    log.info("FULLTEXT package search disabled because {} is missing",
                            "ft_vuln_intel_package_name");
                } else {
                    log.debug("FULLTEXT package search skipped: {}", ex.getMessage());
                }
            }
        }
        if (found.size() < MAX_PACKAGES) {
            mergePackageRows(found,
                    entryRepository.findDistinctPackagesByContains(ecosystem, keyword,
                            MAX_PACKAGES - found.size()));
        }
        return new ArrayList<VulnIntelPackageRef>(found.values());
    }

    private boolean isPackageFullTextAvailable() {
        Boolean cached = packageFullTextAvailable;
        if (cached != null) {
            return cached.booleanValue();
        }
        try {
            boolean available = entryRepository.hasPackageNameFullTextIndex();
            packageFullTextAvailable = Boolean.valueOf(available);
            if (!available) {
                log.info("FULLTEXT package search skipped: ft_vuln_intel_package_name index not found");
            }
            return available;
        } catch (Exception ex) {
            packageFullTextAvailable = Boolean.FALSE;
            log.debug("FULLTEXT package index probe failed: {}", ex.getMessage());
            return false;
        }
    }

    private boolean isMissingFullTextIndexError(Exception ex) {
        Throwable current = ex;
        while (current != null) {
            String message = current.getMessage();
            if (message != null && message.contains("FULLTEXT index")) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private String toFullTextBooleanQuery(String keyword) {
        String sanitized = keyword.replaceAll("[^\\p{L}\\p{N}._:-]+", " ").trim();
        if (sanitized.isEmpty()) {
            return keyword;
        }
        StringBuilder sb = new StringBuilder();
        for (String token : sanitized.split("\\s+")) {
            if (token.length() < MIN_FULLTEXT_KEYWORD_LEN) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append('+').append(token).append('*');
        }
        if (sb.length() == 0) {
            return sanitized + "*";
        }
        return sb.toString();
    }

    private void mergePackageRows(LinkedHashMap<String, VulnIntelPackageRef> found, List<Object[]> rows) {
        if (rows == null) {
            return;
        }
        for (Object[] row : rows) {
            if (found.size() >= MAX_PACKAGES || row == null || row.length < 2) {
                continue;
            }
            String eco = row[0] != null ? row[0].toString() : null;
            String pkg = row[1] != null ? row[1].toString() : null;
            if (!StringUtils.hasText(eco) || !StringUtils.hasText(pkg)) {
                continue;
            }
            String key = eco + "|" + pkg;
            if (!found.containsKey(key)) {
                found.put(key, new VulnIntelPackageRef(eco, pkg));
            }
        }
    }

    private List<VulnIntelEntry> fetchEntriesForPackages(
            List<VulnIntelPackageRef> packages, String ecosystemFilter, int maxFindings) {
        Map<String, List<String>> namesByEco = new LinkedHashMap<String, List<String>>();
        for (VulnIntelPackageRef ref : packages) {
            if (!"all".equals(ecosystemFilter) && !ecosystemFilter.equals(ref.getEcosystem())) {
                continue;
            }
            List<String> names = namesByEco.get(ref.getEcosystem());
            if (names == null) {
                names = new ArrayList<String>();
                namesByEco.put(ref.getEcosystem(), names);
            }
            if (!names.contains(ref.getPackageName())) {
                names.add(ref.getPackageName());
            }
        }
        List<VulnIntelEntry> merged = new ArrayList<VulnIntelEntry>();
        for (Map.Entry<String, List<String>> group : namesByEco.entrySet()) {
            if (merged.size() >= maxFindings) {
                break;
            }
            int remaining = maxFindings - merged.size();
            List<VulnIntelEntry> chunk = entryRepository.findByEcosystemAndPackageNameInOrderByPublishedDesc(
                    group.getKey(),
                    group.getValue(),
                    PageRequest.of(0, remaining));
            merged.addAll(chunk);
        }
        return sortAndTrimEntries(merged);
    }

    private List<VulnIntelEntry> sortAndTrimEntries(List<VulnIntelEntry> entries) {
        if (entries.size() <= 1) {
            return entries;
        }
        entries.sort(new java.util.Comparator<VulnIntelEntry>() {
            @Override
            public int compare(VulnIntelEntry a, VulnIntelEntry b) {
                if (a.getPublished() == null && b.getPublished() == null) {
                    return 0;
                }
                if (a.getPublished() == null) {
                    return 1;
                }
                if (b.getPublished() == null) {
                    return -1;
                }
                return b.getPublished().compareTo(a.getPublished());
            }
        });
        if (entries.size() > MAX_FINDINGS) {
            return entries.subList(0, MAX_FINDINGS);
        }
        return entries;
    }

    private LocalSearchResult buildSearchResult(
            List<VulnIntelEntry> entries,
            List<VulnIntelPackageRef> matchedPackages,
            LocalSearchResult result) {
        Map<String, ComponentRiskFindingDTO> deduped = new LinkedHashMap<String, ComponentRiskFindingDTO>();
        Set<String> packageKeys = new LinkedHashSet<String>();
        if (matchedPackages != null) {
            for (VulnIntelPackageRef ref : matchedPackages) {
                if (packageKeys.size() < MAX_PACKAGES) {
                    packageKeys.add(ref.getEcosystem() + "|" + ref.getPackageName());
                }
            }
        }
        for (VulnIntelEntry entry : entries) {
            String key = entry.getEcosystem() + "|" + entry.getPackageName() + "|" + entry.getOsvId();
            if (!deduped.containsKey(key)) {
                deduped.put(key, ComponentRiskMapper.toFindingDto(OsvVulnJsonMapper.toFindingSnapshot(entry)));
            }
            if (packageKeys.size() < MAX_PACKAGES) {
                packageKeys.add(entry.getEcosystem() + "|" + entry.getPackageName());
            }
        }
        result.findings = new ArrayList<ComponentRiskFindingDTO>(deduped.values());
        ComponentRiskFindingSorter.sortByPublishedDesc(result.findings);
        result.packages = buildPackages(packageKeys);
        result.fromLocal = true;
        return result;
    }

    private List<ComponentRiskPackageDTO> buildPackages(Set<String> keys) {
        List<ComponentRiskPackageDTO> packages = new ArrayList<ComponentRiskPackageDTO>();
        for (String key : keys) {
            int sep = key.indexOf('|');
            if (sep <= 0) {
                continue;
            }
            ComponentRiskPackageDTO dto = new ComponentRiskPackageDTO();
            dto.setEcosystem(key.substring(0, sep));
            dto.setPackageName(key.substring(sep + 1));
            packages.add(dto);
        }
        return packages;
    }

    public static class LocalSearchResult {
        public boolean fromLocal;
        public boolean packagesTruncated;
        public boolean findingsTruncated;
        public List<ComponentRiskPackageDTO> packages = new ArrayList<ComponentRiskPackageDTO>();
        public List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
    }
}
