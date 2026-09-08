package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.util.StringUtils;

import java.net.URLEncoder;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 将 OSV JSON  advisory 解析为本地库条目（每个受影响 package 一行）。
 */
public final class OsvVulnJsonMapper {

    private OsvVulnJsonMapper() {
    }

    public static List<VulnIntelEntry> mapAdvisory(JSONObject vuln, String targetEcosystem, LocalDateTime syncedAt) {
        List<VulnIntelEntry> entries = new ArrayList<VulnIntelEntry>();
        if (vuln == null) {
            return entries;
        }
        String osvId = vuln.getString("id");
        if (!StringUtils.hasText(osvId)) {
            return entries;
        }
        String summary = firstNonBlank(vuln.getString("summary"), vuln.getString("details"));
        String severity = mapSeverity(vuln);
        String cveIds = String.join(",", extractCveIds(vuln));
        LocalDateTime published = parseTime(vuln.getString("published"));
        LocalDateTime modified = parseTime(vuln.getString("modified"));
        String detailsUrl = "https://osv.dev/vulnerability/" + urlEncodePath(osvId);

        JSONArray affected = vuln.getJSONArray("affected");
        if (affected == null || affected.isEmpty()) {
            return entries;
        }
        Map<String, VulnIntelEntry> byPackageKey = new LinkedHashMap<String, VulnIntelEntry>();
        for (int i = 0; i < affected.size(); i++) {
            JSONObject item = affected.getJSONObject(i);
            if (item == null) {
                continue;
            }
            JSONObject packageObj = item.getJSONObject("package");
            if (packageObj == null) {
                continue;
            }
            String ecosystem = packageObj.getString("ecosystem");
            String packageName = packageObj.getString("name");
            if (!StringUtils.hasText(ecosystem) || !StringUtils.hasText(packageName)) {
                continue;
            }
            if (targetEcosystem != null && !targetEcosystem.equals(ecosystem)) {
                continue;
            }
            String dedupeKey = ecosystem + "|" + packageName + "|" + osvId;
            VulnIntelEntry existing = byPackageKey.get(dedupeKey);
            List<String> versionLabels = OsvAffectedVersionParser.extractFromAffectedItem(item);
            if (existing == null) {
                VulnIntelEntry entry = new VulnIntelEntry();
                entry.setEcosystem(ecosystem);
                entry.setPackageName(packageName);
                entry.setOsvId(osvId);
                entry.setCveIds(cveIds);
                entry.setSeverity(severity);
                entry.setSummary(trimSummary(summary));
                entry.setPublished(published);
                entry.setModified(modified);
                entry.setAffectedVersions(JSON.toJSONString(versionLabels));
                entry.setDetailsUrl(detailsUrl);
                entry.setSyncedAt(syncedAt);
                byPackageKey.put(dedupeKey, entry);
            } else {
                existing.setAffectedVersions(JSON.toJSONString(
                        mergeVersionLabels(existing.getAffectedVersions(), versionLabels)));
            }
        }
        entries.addAll(byPackageKey.values());
        return entries;
    }

    private static List<String> mergeVersionLabels(String existingJson, List<String> additional) {
        LinkedHashSet<String> merged = new LinkedHashSet<String>();
        if (StringUtils.hasText(existingJson)) {
            try {
                JSONArray arr = JSON.parseArray(existingJson);
                if (arr != null) {
                    for (int i = 0; i < arr.size(); i++) {
                        String v = arr.getString(i);
                        if (StringUtils.hasText(v)) {
                            merged.add(v);
                        }
                    }
                }
            } catch (Exception ignore) {
                // ignore malformed cache
            }
        }
        if (additional != null) {
            for (String v : additional) {
                if (StringUtils.hasText(v)) {
                    merged.add(v);
                }
            }
        }
        List<String> result = new ArrayList<String>();
        int count = 0;
        for (String v : merged) {
            result.add(v);
            count++;
            if (count >= 16) {
                break;
            }
        }
        return result;
    }

    public static ComponentRiskMapper.FindingSnapshot toFindingSnapshot(VulnIntelEntry entry) {
        ComponentRiskMapper.FindingSnapshot snap = new ComponentRiskMapper.FindingSnapshot();
        snap.ecosystem = entry.getEcosystem();
        snap.packageName = entry.getPackageName();
        snap.vulnId = entry.getOsvId();
        snap.severity = entry.getSeverity();
        snap.summary = entry.getSummary();
        snap.published = entry.getPublished() != null ? entry.getPublished().toString() : null;
        snap.detailsUrl = entry.getDetailsUrl();
        snap.cvssScore = entry.getCvssScore();
        if (StringUtils.hasText(entry.getCveIds())) {
            String[] parts = entry.getCveIds().split(",");
            for (String part : parts) {
                if (StringUtils.hasText(part)) {
                    snap.cveIds.add(part.trim());
                }
            }
        }
        if (StringUtils.hasText(entry.getAffectedVersions())) {
            try {
                JSONArray arr = JSON.parseArray(entry.getAffectedVersions());
                if (arr != null) {
                    for (int i = 0; i < arr.size(); i++) {
                        String v = arr.getString(i);
                        if (StringUtils.hasText(v)) {
                            snap.affectedVersions.add(v);
                        }
                    }
                }
            } catch (Exception ignore) {
                // ignore malformed cache
            }
        }
        return snap;
    }

    public static Double extractCvssScore(JSONObject vuln) {
        if (vuln == null) {
            return null;
        }
        JSONArray severities = vuln.getJSONArray("severity");
        if (severities == null) {
            return null;
        }
        for (int i = 0; i < severities.size(); i++) {
            JSONObject item = severities.getJSONObject(i);
            if (item == null) {
                continue;
            }
            String score = item.getString("score");
            if (!StringUtils.hasText(score)) {
                continue;
            }
            double parsed = parseScore(score);
            if (parsed >= 0) {
                return parsed;
            }
        }
        return null;
    }

    private static String mapSeverity(JSONObject vuln) {
        JSONObject dbSpecific = vuln.getJSONObject("database_specific");
        if (dbSpecific != null && StringUtils.hasText(dbSpecific.getString("severity"))) {
            return dbSpecific.getString("severity").trim().toUpperCase(Locale.ROOT);
        }
        JSONArray severities = vuln.getJSONArray("severity");
        if (severities != null) {
            for (int i = 0; i < severities.size(); i++) {
                JSONObject item = severities.getJSONObject(i);
                if (item == null) {
                    continue;
                }
                String score = item.getString("score");
                if (StringUtils.hasText(score)) {
                    return cvssScoreToLabel(parseScore(score));
                }
            }
        }
        return "UNKNOWN";
    }

    private static double parseScore(String score) {
        try {
            return Double.parseDouble(score.trim());
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    private static String cvssScoreToLabel(double score) {
        if (score >= 9.0) {
            return "CRITICAL";
        }
        if (score >= 7.0) {
            return "HIGH";
        }
        if (score >= 4.0) {
            return "MEDIUM";
        }
        if (score >= 0) {
            return "LOW";
        }
        return "UNKNOWN";
    }

    private static Set<String> extractCveIds(JSONObject vuln) {
        Set<String> cveIds = new HashSet<String>();
        JSONArray aliases = vuln.getJSONArray("aliases");
        if (aliases != null) {
            for (int i = 0; i < aliases.size(); i++) {
                String alias = aliases.getString(i);
                if (alias != null && alias.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
                    cveIds.add(alias.toUpperCase(Locale.ROOT));
                }
            }
        }
        String id = vuln.getString("id");
        if (id != null && id.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
            cveIds.add(id.toUpperCase(Locale.ROOT));
        }
        return cveIds;
    }

    private static LocalDateTime parseTime(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        try {
            return LocalDateTime.parse(value.replace("Z", "").substring(0, Math.min(19, value.length())));
        } catch (DateTimeParseException ex) {
            return null;
        }
    }

    private static String firstNonBlank(String first, String second) {
        if (StringUtils.hasText(first)) {
            return first.trim();
        }
        return second != null ? second.trim() : "";
    }

    private static String trimSummary(String summary) {
        if (!StringUtils.hasText(summary)) {
            return "";
        }
        String trimmed = summary.trim();
        return trimmed.length() > 2000 ? trimmed.substring(0, 2000) : trimmed;
    }

    private static String urlEncodePath(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (Exception ex) {
            return value;
        }
    }
}
