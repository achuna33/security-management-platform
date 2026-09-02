package com.codeaudit.code_audit_backend.export;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
public class SarifExportService {

    private static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    private static final String VERSION = "2.1.0";

    public Map<String, Object> buildDocument(List<VulnerabilityDTO> vulnerabilities, Long taskId, String toolName) {
        Map<String, Object> document = new LinkedHashMap<String, Object>();
        document.put("$schema", SCHEMA);
        document.put("version", VERSION);

        List<Map<String, Object>> runs = new ArrayList<Map<String, Object>>();
        Map<String, Object> run = new LinkedHashMap<String, Object>();
        run.put("tool", buildTool(vulnerabilities, toolName));
        run.put("results", buildResults(vulnerabilities));
        if (taskId != null) {
            Map<String, Object> automation = new LinkedHashMap<String, Object>();
            automation.put("guid", String.valueOf(taskId));
            run.put("automationDetails", automation);
        }
        runs.add(run);
        document.put("runs", runs);
        return document;
    }

    private Map<String, Object> buildTool(List<VulnerabilityDTO> vulnerabilities, String toolName) {
        Map<String, Object> driver = new LinkedHashMap<String, Object>();
        driver.put("name", StringUtils.hasText(toolName) ? toolName : "AICodeaudit");
        driver.put("version", "1.0.0");
        driver.put("informationUri", "https://github.com/aicodeaudit");
        driver.put("rules", buildRules(vulnerabilities));

        Map<String, Object> tool = new LinkedHashMap<String, Object>();
        tool.put("driver", driver);
        return tool;
    }

    private List<Map<String, Object>> buildRules(List<VulnerabilityDTO> vulnerabilities) {
        Set<String> ruleIds = new LinkedHashSet<String>();
        List<Map<String, Object>> rules = new ArrayList<Map<String, Object>>();
        for (VulnerabilityDTO vuln : vulnerabilities) {
            String ruleId = resolveRuleId(vuln);
            if (!ruleIds.add(ruleId)) {
                continue;
            }
            Map<String, Object> rule = new LinkedHashMap<String, Object>();
            rule.put("id", ruleId);
            rule.put("name", StringUtils.hasText(vuln.getName()) ? vuln.getName() : ruleId);
            rule.put("shortDescription", buildText(StringUtils.hasText(vuln.getType()) ? vuln.getType() : ruleId));
            if (StringUtils.hasText(vuln.getDescription())) {
                rule.put("fullDescription", buildText(vuln.getDescription()));
            }
            rule.put("defaultConfiguration", defaultConfiguration(vuln.getSeverity()));
            rules.add(rule);
        }
        return rules;
    }

    private List<Map<String, Object>> buildResults(List<VulnerabilityDTO> vulnerabilities) {
        List<Map<String, Object>> results = new ArrayList<Map<String, Object>>();
        for (VulnerabilityDTO vuln : vulnerabilities) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            result.put("ruleId", resolveRuleId(vuln));
            result.put("level", mapLevel(vuln.getSeverity()));
            result.put("message", buildText(buildMessage(vuln)));
            result.put("locations", buildLocations(vuln));
            result.put("partialFingerprints", partialFingerprints(vuln));
            result.put("properties", buildProperties(vuln));
            results.add(result);
        }
        return results;
    }

    private Map<String, Object> buildProperties(VulnerabilityDTO vuln) {
        Map<String, Object> properties = new LinkedHashMap<String, Object>();
        if (vuln.getId() != null) {
            properties.put("vulnerabilityId", vuln.getId());
        }
        if (vuln.getFindingId() != null) {
            properties.put("findingId", vuln.getFindingId());
        }
        if (StringUtils.hasText(vuln.getFingerprint())) {
            properties.put("fingerprint", vuln.getFingerprint());
        }
        if (StringUtils.hasText(vuln.getDiffStatus())) {
            properties.put("diffStatus", vuln.getDiffStatus());
        }
        if (StringUtils.hasText(vuln.getStatus())) {
            properties.put("triageStatus", vuln.getStatus());
        }
        if (StringUtils.hasText(vuln.getResolutionType())) {
            properties.put("resolutionType", vuln.getResolutionType());
        }
        if (StringUtils.hasText(vuln.getAiSuggestedStatus())) {
            properties.put("aiSuggestedStatus", vuln.getAiSuggestedStatus());
        }
        return properties;
    }

    private Map<String, String> partialFingerprints(VulnerabilityDTO vuln) {
        Map<String, String> fingerprints = new HashMap<String, String>();
        if (StringUtils.hasText(vuln.getFingerprint())) {
            fingerprints.put("stableFingerprint/v1", vuln.getFingerprint());
        } else if (vuln.getId() != null) {
            fingerprints.put("primaryLocationLineHash", String.valueOf(vuln.getId()));
        }
        return fingerprints;
    }

    private List<Map<String, Object>> buildLocations(VulnerabilityDTO vuln) {
        Map<String, Object> region = new LinkedHashMap<String, Object>();
        region.put("startLine", parseLine(vuln.getLine()));

        Map<String, Object> artifact = new LinkedHashMap<String, Object>();
        artifact.put("location", artifactLocation(vuln.getFile()));

        Map<String, Object> physicalLocation = new LinkedHashMap<String, Object>();
        physicalLocation.put("artifactLocation", artifact);
        physicalLocation.put("region", region);

        Map<String, Object> location = new LinkedHashMap<String, Object>();
        location.put("physicalLocation", physicalLocation);

        List<Map<String, Object>> locations = new ArrayList<Map<String, Object>>();
        locations.add(location);
        return locations;
    }

    private Map<String, Object> artifactLocation(String file) {
        Map<String, Object> location = new LinkedHashMap<String, Object>();
        location.put("uri", StringUtils.hasText(file) ? file : "unknown");
        return location;
    }

    private Map<String, Object> buildText(String text) {
        Map<String, Object> message = new LinkedHashMap<String, Object>();
        message.put("text", text == null ? "" : text);
        return message;
    }

    private Map<String, Object> defaultConfiguration(String severity) {
        Map<String, Object> config = new LinkedHashMap<String, Object>();
        config.put("level", mapLevel(severity));
        return config;
    }

    private String buildMessage(VulnerabilityDTO vuln) {
        if (StringUtils.hasText(vuln.getDescription())) {
            return vuln.getDescription();
        }
        if (StringUtils.hasText(vuln.getName())) {
            return vuln.getName();
        }
        return resolveRuleId(vuln);
    }

    private String resolveRuleId(VulnerabilityDTO vuln) {
        if (StringUtils.hasText(vuln.getSlink())) {
            return vuln.getSlink().trim();
        }
        if (StringUtils.hasText(vuln.getType())) {
            return vuln.getType().trim();
        }
        return "AICodeaudit/unknown";
    }

    private String mapLevel(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "warning";
        }
        String normalized = severity.trim().toUpperCase(Locale.ROOT);
        if ("CRITICAL".equals(normalized) || "HIGH".equals(normalized)) {
            return "error";
        }
        if ("MEDIUM".equals(normalized)) {
            return "warning";
        }
        return "note";
    }

    private int parseLine(String line) {
        if (!StringUtils.hasText(line)) {
            return 1;
        }
        try {
            return Integer.parseInt(line.trim());
        } catch (NumberFormatException ex) {
            return 1;
        }
    }
}
