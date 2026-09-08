package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.Locale;

@Component
@Slf4j
public class VulnIntelNvdClient {

    private static final int CONNECT_TIMEOUT_MS = 10000;
    private static final int READ_TIMEOUT_MS = 30000;

    private final RestTemplate restTemplate;

    @Value("${vuln.intel.nvd.api-url:https://services.nvd.nist.gov/rest/json/cves/2.0}")
    private String nvdApiUrl;

    @Value("${vuln.intel.nvd.api-key:}")
    private String nvdApiKey;

    public VulnIntelNvdClient() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(CONNECT_TIMEOUT_MS);
        factory.setReadTimeout(READ_TIMEOUT_MS);
        this.restTemplate = new RestTemplate(factory);
    }

    public CveMetadata fetchCveMetadata(String cveId) {
        if (!StringUtils.hasText(cveId)) {
            return null;
        }
        String normalized = cveId.trim().toUpperCase(Locale.ROOT);
        if (!normalized.startsWith("CVE-")) {
            return null;
        }
        String url = nvdApiUrl.replaceAll("/+$", "") + "?cveId=" + normalized;
        HttpHeaders headers = new HttpHeaders();
        if (StringUtils.hasText(nvdApiKey)) {
            headers.set("apiKey", nvdApiKey.trim());
        }
        try {
            ResponseEntity<String> response = restTemplate.exchange(
                    url, HttpMethod.GET, new HttpEntity<Void>(headers), String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                log.warn("NVD fetch failed for {}: HTTP {}", normalized, response.getStatusCodeValue());
                return null;
            }
            return parseResponse(normalized, response.getBody());
        } catch (RestClientException ex) {
            log.warn("NVD fetch error for {}: {}", normalized, ex.getMessage());
            return null;
        }
    }

    private CveMetadata parseResponse(String cveId, String body) {
        JSONObject root = JSON.parseObject(body);
        JSONArray vulnerabilities = root.getJSONArray("vulnerabilities");
        if (vulnerabilities == null || vulnerabilities.isEmpty()) {
            return null;
        }
        JSONObject wrapper = vulnerabilities.getJSONObject(0);
        if (wrapper == null) {
            return null;
        }
        JSONObject cve = wrapper.getJSONObject("cve");
        if (cve == null) {
            return null;
        }

        CveMetadata meta = new CveMetadata();
        meta.setCveId(cveId);
        meta.setNvdUrl("https://nvd.nist.gov/vuln/detail/" + cveId);
        meta.setSyncedAt(LocalDateTime.now());

        JSONArray descriptions = cve.getJSONArray("descriptions");
        if (descriptions != null) {
            for (int i = 0; i < descriptions.size(); i++) {
                JSONObject desc = descriptions.getJSONObject(i);
                if (desc != null && "en".equalsIgnoreCase(desc.getString("lang"))) {
                    meta.setDescription(desc.getString("value"));
                    break;
                }
            }
            if (!StringUtils.hasText(meta.getDescription()) && !descriptions.isEmpty()) {
                JSONObject first = descriptions.getJSONObject(0);
                if (first != null) {
                    meta.setDescription(first.getString("value"));
                }
            }
        }

        meta.setPublished(parseTime(cve.getString("published")));
        meta.setModified(parseTime(cve.getString("lastModified")));

        CvssParsed cvss = extractCvss(cve);
        if (cvss != null) {
            meta.setCvssScore(cvss.score);
            meta.setCvssSeverity(cvss.severity);
        }
        return meta;
    }

    private CvssParsed extractCvss(JSONObject cve) {
        JSONObject metricsObj = cve.getJSONObject("metrics");
        if (metricsObj != null) {
            CvssParsed from31 = fromMetricArray(metricsObj.getJSONArray("cvssMetricV31"));
            if (from31 != null) {
                return from31;
            }
            CvssParsed from30 = fromMetricArray(metricsObj.getJSONArray("cvssMetricV30"));
            if (from30 != null) {
                return from30;
            }
            CvssParsed from2 = fromMetricArray(metricsObj.getJSONArray("cvssMetricV2"));
            if (from2 != null) {
                return from2;
            }
        }
        return extractCvssLegacy(cve);
    }

    private CvssParsed extractCvssLegacy(JSONObject cve) {
        CvssParsed from31 = fromMetricArray(cve.getJSONArray("cvssMetricV31"));
        if (from31 != null) {
            return from31;
        }
        CvssParsed from30 = fromMetricArray(cve.getJSONArray("cvssMetricV30"));
        if (from30 != null) {
            return from30;
        }
        return fromMetricArray(cve.getJSONArray("cvssMetricV2"));
    }

    private CvssParsed fromMetricArray(JSONArray metrics) {
        if (metrics == null || metrics.isEmpty()) {
            return null;
        }
        for (int i = 0; i < metrics.size(); i++) {
            JSONObject item = metrics.getJSONObject(i);
            if (item == null) {
                continue;
            }
            JSONObject cvssData = item.getJSONObject("cvssData");
            if (cvssData == null) {
                continue;
            }
            Double baseScore = cvssData.getDouble("baseScore");
            String severity = cvssData.getString("baseSeverity");
            if (baseScore == null && item.getDouble("baseScore") != null) {
                baseScore = item.getDouble("baseScore");
            }
            if (!StringUtils.hasText(severity)) {
                severity = item.getString("baseSeverity");
            }
            if (baseScore != null) {
                CvssParsed parsed = new CvssParsed();
                parsed.score = baseScore;
                parsed.severity = StringUtils.hasText(severity)
                        ? severity.trim().toUpperCase(Locale.ROOT)
                        : scoreToSeverity(baseScore);
                return parsed;
            }
        }
        return null;
    }

    private String scoreToSeverity(double score) {
        if (score >= 9.0) {
            return "CRITICAL";
        }
        if (score >= 7.0) {
            return "HIGH";
        }
        if (score >= 4.0) {
            return "MEDIUM";
        }
        return "LOW";
    }

    private LocalDateTime parseTime(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        try {
            String trimmed = value.replace("Z", "");
            if (trimmed.length() > 19) {
                trimmed = trimmed.substring(0, 19);
            }
            return LocalDateTime.parse(trimmed);
        } catch (DateTimeParseException ex) {
            return null;
        }
    }

    public long getRequestDelayMs() {
        return StringUtils.hasText(nvdApiKey) ? 600L : 6500L;
    }

    private static class CvssParsed {
        private Double score;
        private String severity;
    }
}
