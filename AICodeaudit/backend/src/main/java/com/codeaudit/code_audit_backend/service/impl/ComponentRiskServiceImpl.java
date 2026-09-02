package com.codeaudit.code_audit_backend.service.impl;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.component.EcosystemNormalizer;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.dto.ComponentRiskPackageDTO;
import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskFindingSorter;
import com.codeaudit.code_audit_backend.vulnintel.ComponentVersionAdvisor;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskMapper;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskQueryCache;
import com.codeaudit.code_audit_backend.vulnintel.ComponentRiskRegistryClient;
import com.codeaudit.code_audit_backend.vulnintel.OsvAffectedVersionParser;
import com.codeaudit.code_audit_backend.vulnintel.OsvVulnJsonMapper;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelEntry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import javax.annotation.PreDestroy;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

@Service
@Slf4j
public class ComponentRiskServiceImpl implements ComponentRiskService {

    private static final int MAX_PACKAGES = 12;
    private static final int MAX_FINDINGS = 100;
    private static final Pattern VULN_ID_PATTERN = Pattern.compile(
            "^(CVE-\\d{4}-\\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|GO-\\d{4}-\\d+|MAL-\\d{4}-\\d+)$",
            Pattern.CASE_INSENSITIVE);
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 12000;
    private static final String OSV_QUERY_URL = "https://api.osv.dev/v1/query";
    private static final String OSV_VULN_URL = "https://api.osv.dev/v1/vulns";
    private static final String MAVEN_SEARCH_URL = "https://search.maven.org/solrsearch/select";
    private static final String NPM_SEARCH_URL = "https://registry.npmjs.org/-/v1/search";

    private final RestTemplate restTemplate;
    private final VulnIntelQueryService vulnIntelQueryService;
    private final ComponentRiskQueryCache queryCache;
    private final ComponentRiskRegistryClient registryClient;
    private final ScaRuntimeConfig scaRuntimeConfig;
    private ExecutorService queryExecutor;

    @Value("${component.risk.fetch-latest-version:false}")
    private boolean fetchLatestVersion;

    @Value("${component.risk.osv-parallelism:4}")
    private int osvParallelism;

    public ComponentRiskServiceImpl(
            VulnIntelQueryService vulnIntelQueryService,
            ComponentRiskQueryCache queryCache,
            ComponentRiskRegistryClient registryClient,
            ScaRuntimeConfig scaRuntimeConfig) {
        this.vulnIntelQueryService = vulnIntelQueryService;
        this.queryCache = queryCache;
        this.registryClient = registryClient;
        this.scaRuntimeConfig = scaRuntimeConfig;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(CONNECT_TIMEOUT_MS);
        factory.setReadTimeout(READ_TIMEOUT_MS);
        this.restTemplate = new RestTemplate(factory);
    }

    @javax.annotation.PostConstruct
    public void initQueryExecutor() {
        int threads = Math.max(2, Math.min(8, osvParallelism > 0 ? osvParallelism : 4));
        queryExecutor = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "component-risk-query");
            t.setDaemon(true);
            return t;
        });
    }

    @PreDestroy
    public void shutdownQueryExecutor() {
        if (queryExecutor != null) {
            queryExecutor.shutdown();
            try {
                queryExecutor.awaitTermination(3, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public ComponentRiskSearchResultDTO search(String keyword, String ecosystem, String searchType, String version) {
        String type = normalizeSearchType(searchType);
        String normalizedVersion = normalizeVersion(version);
        boolean autoSwitchedFromComponent = false;
        if ("component".equals(type) && StringUtils.hasText(keyword)
                && VULN_ID_PATTERN.matcher(keyword.trim()).matches()) {
            type = "cve";
            autoSwitchedFromComponent = true;
        }
        String cacheKey = ComponentRiskQueryCache.buildKey(type, ecosystem, keyword, normalizedVersion);
        ComponentRiskSearchResultDTO cached = queryCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        ComponentRiskSearchResultDTO result;
        if ("cve".equals(type)) {
            if (StringUtils.hasText(normalizedVersion)) {
                throw new IllegalArgumentException("CVE / 漏洞编号搜索不支持版本参数");
            }
            result = searchByVulnId(keyword, ecosystem);
            if (autoSwitchedFromComponent) {
                result.getWarnings().add(0,
                        "输入为漏洞编号格式，已自动按 CVE / 漏洞编号 查询（非组件名称搜索）");
            }
        } else {
            result = searchByComponentName(keyword, ecosystem, normalizedVersion);
        }
        queryCache.put(cacheKey, result);
        return result;
    }

    @Override
    public List<ComponentRiskFindingDTO> lookupPackageVulnerabilities(
            String ecosystem, String packageName, String version, List<String> warnings) {
        List<String> sink = warnings != null ? warnings : new ArrayList<String>();
        if (!StringUtils.hasText(packageName)) {
            return Collections.emptyList();
        }
        String eco = normalizeEcosystem(StringUtils.hasText(ecosystem) ? ecosystem : "Maven");
        String normalizedVersion = normalizeVersion(version);
        if (!StringUtils.hasText(normalizedVersion)) {
            sink.add("组件 " + packageName + " 无可靠版本，跳过 CVE 匹配");
            return Collections.emptyList();
        }

        List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
        if (scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData()) {
            for (String candidate : resolveLocalPackageCandidates(eco, packageName.trim())) {
                findings.addAll(vulnIntelQueryService.lookupPackageFindings(eco, candidate));
            }
            return filterFindingsByVersion(findings, normalizedVersion, sink);
        }

        sink.add("本地漏洞库未启用或暂无数据，扫描阶段跳过在线组件漏洞查询: " + packageName);
        return Collections.emptyList();
    }

    private List<String> resolveLocalPackageCandidates(String ecosystem, String packageName) {
        Set<String> candidates = new HashSet<String>();
        candidates.add(packageName);
        VulnIntelQueryService.LocalSearchResult local = vulnIntelQueryService.searchLocal(packageName, ecosystem);
        if (local != null && local.packages != null) {
            for (ComponentRiskPackageDTO pkg : local.packages) {
                if (pkg != null && StringUtils.hasText(pkg.getPackageName())) {
                    candidates.add(pkg.getPackageName());
                }
            }
        }
        return new ArrayList<String>(candidates);
    }

    private List<ComponentRiskFindingDTO> filterFindingsByVersion(
            List<ComponentRiskFindingDTO> findings, String version, List<String> warnings) {
        if (!StringUtils.hasText(version) || findings == null || findings.isEmpty()) {
            return findings != null ? findings : Collections.<ComponentRiskFindingDTO>emptyList();
        }
        List<ComponentRiskFindingDTO> filtered = new ArrayList<ComponentRiskFindingDTO>();
        for (ComponentRiskFindingDTO finding : findings) {
            List<String> affected = finding.getAffectedVersions();
            if (affected == null || affected.isEmpty()) {
                filtered.add(finding);
                continue;
            }
            if (ComponentVersionAdvisor.isVersionAffected(version, affected)) {
                filtered.add(finding);
            }
        }
        return filtered;
    }

    private ComponentRiskSearchResultDTO searchByComponentName(String keyword, String ecosystem, String requestedVersion) {
        String trimmed = keyword != null ? keyword.trim() : "";
        if (!StringUtils.hasText(trimmed)) {
            throw new IllegalArgumentException("组件名称不能为空");
        }
        if (trimmed.length() > 200) {
            throw new IllegalArgumentException("组件名称过长（最多 200 字符）");
        }

        String eco = normalizeEcosystem(ecosystem);
        ComponentRiskSearchResultDTO result = new ComponentRiskSearchResultDTO();
        result.setKeyword(trimmed);
        result.setEcosystem(eco);
        result.setSearchType("component");
        result.setRequestedVersion(requestedVersion);

        if (scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData()) {
            VulnIntelQueryService.LocalSearchResult local = vulnIntelQueryService.searchLocal(trimmed, eco);
            if (!local.findings.isEmpty()) {
                result.setMatchedPackages(local.packages);
                result.setFindings(local.findings);
                result.setDataSource("local");
                addLocalTruncationWarnings(result, local);
                finalizeComponentSearchResult(result, requestedVersion, result.getWarnings(), false);
                return result;
            }
            if (!scaRuntimeConfig.isOnlineFallback()) {
                result.setDataSource("local");
                result.getWarnings().add("本地漏洞库未命中，可尝试同步漏洞库或开启在线回退");
                return result;
            }
            result.getWarnings().add("本地漏洞库未命中，正在使用在线 OSV 查询…");
        }

        List<ComponentRiskPackageDTO> packages = resolvePackages(trimmed, eco, result.getWarnings());
        result.setMatchedPackages(packages);

        Map<String, ComponentRiskFindingDTO> deduped = queryOsvParallel(packages, requestedVersion, result.getWarnings());
        result.setFindings(new ArrayList<ComponentRiskFindingDTO>(deduped.values()));
        ComponentRiskFindingSorter.sortByPublishedDesc(result.getFindings());
        trimFindingsIfNeeded(result);
        result.setDataSource(scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData() ? "hybrid" : "online");
        finalizeComponentSearchResult(result, requestedVersion, result.getWarnings(), fetchLatestVersion);
        return result;
    }

    /** 先基于完整漏洞列表 enrich 包信息，再按版本过滤展示用 findings */
    private void finalizeComponentSearchResult(
            ComponentRiskSearchResultDTO result,
            String requestedVersion,
            List<String> warnings,
            boolean lookupLatestFromRegistry) {
        enrichPackageVersions(result, requestedVersion, warnings, lookupLatestFromRegistry);
        applyVersionFilter(result, requestedVersion);
    }

    private Map<String, ComponentRiskFindingDTO> queryOsvParallel(
            List<ComponentRiskPackageDTO> packages,
            String requestedVersion,
            List<String> warnings) {
        Map<String, ComponentRiskFindingDTO> deduped = new LinkedHashMap<String, ComponentRiskFindingDTO>();
        if (packages == null || packages.isEmpty()) {
            return deduped;
        }
        if (packages.size() == 1 || queryExecutor == null) {
            for (ComponentRiskPackageDTO pkg : packages) {
                mergeFindings(deduped, pkg, queryOsv(pkg, requestedVersion, warnings));
            }
            return deduped;
        }
        List<String> syncWarnings = Collections.synchronizedList(warnings);
        List<Future<List<ComponentRiskFindingDTO>>> futures = new ArrayList<Future<List<ComponentRiskFindingDTO>>>();
        for (final ComponentRiskPackageDTO pkg : packages) {
            futures.add(queryExecutor.submit(new Callable<List<ComponentRiskFindingDTO>>() {
                @Override
                public List<ComponentRiskFindingDTO> call() {
                    return queryOsv(pkg, requestedVersion, syncWarnings);
                }
            }));
        }
        for (int i = 0; i < futures.size(); i++) {
            try {
                List<ComponentRiskFindingDTO> pkgFindings = futures.get(i).get(READ_TIMEOUT_MS + 2000L, TimeUnit.MILLISECONDS);
                mergeFindings(deduped, packages.get(i), pkgFindings);
            } catch (Exception ex) {
                log.warn("Parallel OSV query failed for {}: {}", packages.get(i).getPackageName(), ex.getMessage());
                warnings.add("OSV 并行查询失败 (" + packages.get(i).getPackageName() + ")");
            }
        }
        return deduped;
    }

    private void mergeFindings(
            Map<String, ComponentRiskFindingDTO> deduped,
            ComponentRiskPackageDTO pkg,
            List<ComponentRiskFindingDTO> pkgFindings) {
        if (pkgFindings == null) {
            return;
        }
        for (ComponentRiskFindingDTO finding : pkgFindings) {
            String key = pkg.getEcosystem() + "|" + pkg.getPackageName() + "|" + finding.getVulnId();
            if (!deduped.containsKey(key)) {
                deduped.put(key, finding);
            }
        }
    }

    private ComponentRiskSearchResultDTO searchByVulnId(String keyword, String ecosystem) {
        String trimmed = keyword != null ? keyword.trim() : "";
        if (!StringUtils.hasText(trimmed)) {
            throw new IllegalArgumentException("CVE / 漏洞编号不能为空");
        }
        if (trimmed.length() > 128) {
            throw new IllegalArgumentException("漏洞编号过长（最多 128 字符）");
        }
        if (!VULN_ID_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("漏洞编号格式无效，支持 CVE-YYYY-NNNN、GHSA-xxxx 等 OSV ID");
        }

        String eco = normalizeEcosystem(ecosystem);
        ComponentRiskSearchResultDTO result = new ComponentRiskSearchResultDTO();
        result.setKeyword(trimmed);
        result.setEcosystem(eco);
        result.setSearchType("cve");

        if (scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData()) {
            VulnIntelQueryService.LocalSearchResult local = vulnIntelQueryService.searchLocalByVulnId(trimmed, eco);
            if (!local.findings.isEmpty()) {
                result.setMatchedPackages(local.packages);
                result.setFindings(local.findings);
                result.setDataSource("local");
                addLocalTruncationWarnings(result, local);
                enrichPackageVersions(result, null, result.getWarnings(), false);
                return result;
            }
            if (!scaRuntimeConfig.isOnlineFallback()) {
                result.setDataSource("local");
                result.getWarnings().add("本地漏洞库未命中该编号，可尝试同步漏洞库或开启在线回退");
                return result;
            }
            result.getWarnings().add("本地漏洞库未命中，正在从 OSV 在线查询…");
        }

        JSONObject vuln = fetchOsvVulnById(trimmed, result.getWarnings());
        if (vuln == null) {
            result.setDataSource(scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData() ? "hybrid" : "online");
            result.getWarnings().add("未找到漏洞编号: " + trimmed);
            return result;
        }

        String targetEco = "all".equals(eco) ? null : eco;
        List<VulnIntelEntry> mapped = OsvVulnJsonMapper.mapAdvisory(vuln, targetEco, java.time.LocalDateTime.now());
        Map<String, ComponentRiskFindingDTO> deduped = new LinkedHashMap<String, ComponentRiskFindingDTO>();
        Map<String, ComponentRiskPackageDTO> packages = new LinkedHashMap<String, ComponentRiskPackageDTO>();
        for (VulnIntelEntry entry : mapped) {
            String pkgKey = entry.getEcosystem() + "|" + entry.getPackageName();
            if (!packages.containsKey(pkgKey)) {
                packages.put(pkgKey, buildPackage(entry.getEcosystem(), entry.getPackageName(), null));
            }
            String findingKey = pkgKey + "|" + entry.getOsvId();
            if (!deduped.containsKey(findingKey)) {
                deduped.put(findingKey, ComponentRiskMapper.toFindingDto(OsvVulnJsonMapper.toFindingSnapshot(entry)));
            }
        }
        result.setMatchedPackages(new ArrayList<ComponentRiskPackageDTO>(packages.values()));
        result.setFindings(new ArrayList<ComponentRiskFindingDTO>(deduped.values()));
        ComponentRiskFindingSorter.sortByPublishedDesc(result.getFindings());
        trimFindingsIfNeeded(result);
        result.setDataSource(scaRuntimeConfig.isLocalFirst() && vulnIntelQueryService.hasLocalData() ? "hybrid" : "online");
        enrichPackageVersions(result, null, result.getWarnings(), fetchLatestVersion);
        return result;
    }

    private void trimFindingsIfNeeded(ComponentRiskSearchResultDTO result) {
        if (result.getFindings().size() > MAX_FINDINGS) {
            result.setFindings(new ArrayList<ComponentRiskFindingDTO>(
                    result.getFindings().subList(0, MAX_FINDINGS)));
            result.getWarnings().add("漏洞结果已截断至 " + MAX_FINDINGS + " 条，请缩小组件范围或指定版本");
        }
    }

    private void addLocalTruncationWarnings(ComponentRiskSearchResultDTO result, VulnIntelQueryService.LocalSearchResult local) {
        if (local.packagesTruncated) {
            result.getWarnings().add("匹配组件已截断至 " + MAX_PACKAGES + " 个，请使用更精确的组件名");
        }
        if (local.findingsTruncated) {
            result.getWarnings().add("漏洞结果已截断至 " + MAX_FINDINGS + " 条，请缩小组件范围或指定版本");
        }
        if (local.fromLocal && scaRuntimeConfig.isOnlineFallback()) {
            result.getWarnings().add("结果来自本地漏洞库；组件候选不会再次请求在线 registry 补充");
        }
    }

    private void applyVersionFilter(ComponentRiskSearchResultDTO result, String requestedVersion) {
        if (!StringUtils.hasText(requestedVersion)) {
            return;
        }
        int beforeCount = result.getFindings().size();
        List<ComponentRiskFindingDTO> filtered = new ArrayList<ComponentRiskFindingDTO>();
        for (ComponentRiskFindingDTO finding : result.getFindings()) {
            if (ComponentVersionAdvisor.isVersionAffected(requestedVersion, finding.getAffectedVersions())) {
                filtered.add(finding);
            }
        }
        result.setFindings(filtered);
        if (filtered.isEmpty() && beforeCount > 0) {
            result.getWarnings().add(
                    "指定版本 " + requestedVersion + " 未命中当前漏洞影响范围，该版本可能不受已知漏洞影响");
        }
    }

    private String normalizeVersion(String version) {
        if (!StringUtils.hasText(version)) {
            return null;
        }
        String trimmed = version.trim();
        if (trimmed.length() > 64) {
            throw new IllegalArgumentException("版本号过长（最多 64 字符）");
        }
        return trimmed;
    }

    private JSONObject fetchOsvVulnById(String vulnId, List<String> warnings) {
        try {
            String url = OSV_VULN_URL + "/" + urlEncodePath(vulnId.trim());
            ResponseEntity<String> response = restTemplate.getForEntity(url, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                warnings.add("OSV 查询失败 (" + vulnId + "): HTTP " + response.getStatusCodeValue());
                return null;
            }
            return JSON.parseObject(response.getBody());
        } catch (RestClientException ex) {
            log.warn("OSV vuln lookup failed for {}: {}", vulnId, ex.getMessage());
            warnings.add("OSV 未找到该漏洞编号 (" + vulnId + ")");
            return null;
        }
    }

    private String normalizeSearchType(String searchType) {
        if (!StringUtils.hasText(searchType)) {
            return "component";
        }
        String value = searchType.trim().toLowerCase(Locale.ROOT);
        if ("cve".equals(value) || "vuln".equals(value) || "vuln_id".equals(value)) {
            return "cve";
        }
        if ("component".equals(value) || "package".equals(value) || "name".equals(value)) {
            return "component";
        }
        throw new IllegalArgumentException("不支持的搜索类型: " + searchType + "（可选: component, cve）");
    }

    private void enrichPackageVersions(
            ComponentRiskSearchResultDTO result,
            String requestedVersion,
            List<String> warnings,
            boolean lookupLatestFromRegistry) {
        ensurePackagesFromFindings(result);
        Map<String, List<String>> affectedByPackage = buildAffectedLabelsByPackage(result.getFindings());
        for (ComponentRiskPackageDTO pkg : result.getMatchedPackages()) {
            String key = packageKey(pkg.getEcosystem(), pkg.getPackageName());
            List<String> affectedLabels = affectedByPackage.get(key);
            if (affectedLabels == null) {
                affectedLabels = Collections.emptyList();
            }
            String safeVersion = ComponentVersionAdvisor.computeSafeVersion(affectedLabels);
            pkg.setSafeVersion(safeVersion);

            List<ComponentRiskFindingDTO> pkgFindings = findFindingsForPackage(result.getFindings(), pkg);
            pkg.setKnownVulnerabilityCount(pkgFindings.size());

            if (StringUtils.hasText(requestedVersion)) {
                pkg.setCurrentVersion(requestedVersion);
                pkg.setCurrentVersionIsSafe(ComponentVersionAdvisor.assessCurrentVersionSafety(
                        requestedVersion,
                        safeVersion,
                        collectAffectedVersionsPerFinding(pkgFindings)));
            }

            if (lookupLatestFromRegistry && !StringUtils.hasText(pkg.getLatestVersion())) {
                List<String> localWarn = new ArrayList<String>();
                String latest = fetchLatestVersion(pkg, localWarn);
                warnings.addAll(localWarn);
                if (StringUtils.hasText(latest)) {
                    pkg.setLatestVersion(latest);
                }
            }

            if (StringUtils.hasText(safeVersion) && StringUtils.hasText(pkg.getLatestVersion())) {
                pkg.setLatestIsSafe(ComponentVersionAdvisor.isAtLeastSafe(pkg.getLatestVersion(), safeVersion));
            } else if (!StringUtils.hasText(safeVersion) && StringUtils.hasText(pkg.getLatestVersion())) {
                pkg.setLatestIsSafe(null);
            }
        }
    }

    private Map<String, List<String>> buildAffectedLabelsByPackage(List<ComponentRiskFindingDTO> findings) {
        Map<String, List<String>> byPackage = new LinkedHashMap<String, List<String>>();
        if (findings == null) {
            return byPackage;
        }
        for (ComponentRiskFindingDTO finding : findings) {
            String key = packageKey(finding.getEcosystem(), finding.getPackageName());
            List<String> labels = byPackage.get(key);
            if (labels == null) {
                labels = new ArrayList<String>();
                byPackage.put(key, labels);
            }
            if (finding.getAffectedVersions() != null) {
                labels.addAll(finding.getAffectedVersions());
            }
        }
        return byPackage;
    }

    private void ensurePackagesFromFindings(ComponentRiskSearchResultDTO result) {
        Map<String, ComponentRiskPackageDTO> byKey = new LinkedHashMap<String, ComponentRiskPackageDTO>();
        for (ComponentRiskPackageDTO pkg : result.getMatchedPackages()) {
            byKey.put(packageKey(pkg.getEcosystem(), pkg.getPackageName()), pkg);
        }
        for (ComponentRiskFindingDTO finding : result.getFindings()) {
            String key = packageKey(finding.getEcosystem(), finding.getPackageName());
            if (!byKey.containsKey(key)) {
                ComponentRiskPackageDTO pkg = buildPackage(finding.getEcosystem(), finding.getPackageName(), null);
                byKey.put(key, pkg);
            }
        }
        result.setMatchedPackages(new ArrayList<ComponentRiskPackageDTO>(byKey.values()));
    }

    private List<ComponentRiskFindingDTO> findFindingsForPackage(
            List<ComponentRiskFindingDTO> findings,
            ComponentRiskPackageDTO pkg) {
        List<ComponentRiskFindingDTO> matched = new ArrayList<ComponentRiskFindingDTO>();
        if (findings == null) {
            return matched;
        }
        for (ComponentRiskFindingDTO finding : findings) {
            if (pkg.getEcosystem().equals(finding.getEcosystem())
                    && pkg.getPackageName().equals(finding.getPackageName())) {
                matched.add(finding);
            }
        }
        return matched;
    }

    private List<List<String>> collectAffectedVersionsPerFinding(List<ComponentRiskFindingDTO> pkgFindings) {
        List<List<String>> affectedPerFinding = new ArrayList<List<String>>();
        for (ComponentRiskFindingDTO finding : pkgFindings) {
            if (finding.getAffectedVersions() != null && !finding.getAffectedVersions().isEmpty()) {
                affectedPerFinding.add(finding.getAffectedVersions());
            } else {
                affectedPerFinding.add(Collections.<String>emptyList());
            }
        }
        return affectedPerFinding;
    }

    private String packageKey(String ecosystem, String packageName) {
        return ecosystem + "|" + packageName;
    }

    private String fetchLatestVersion(ComponentRiskPackageDTO pkg, List<String> warnings) {
        if (!scaRuntimeConfig.isOnlineFallback()) {
            return null;
        }
        if ("npm".equals(pkg.getEcosystem())) {
            return fetchNpmLatestVersion(pkg.getPackageName(), warnings);
        }
        if ("Maven".equals(pkg.getEcosystem())) {
            return fetchMavenLatestVersion(pkg.getPackageName(), warnings);
        }
        return null;
    }

    private String fetchNpmLatestVersion(String packageName, List<String> warnings) {
        try {
            String url = "https://registry.npmjs.org/" + URLEncoder.encode(packageName, "UTF-8");
            ResponseEntity<String> response = registryClient.getRestTemplate().getForEntity(url, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                return null;
            }
            JSONObject root = JSON.parseObject(response.getBody());
            JSONObject distTags = root.getJSONObject("dist-tags");
            if (distTags == null) {
                return null;
            }
            return distTags.getString("latest");
        } catch (Exception ex) {
            log.debug("npm latest version lookup failed for {}: {}", packageName, ex.getMessage());
            return null;
        }
    }

    private String fetchMavenLatestVersion(String packageCoordinate, List<String> warnings) {
        try {
            String url = UriComponentsBuilder.fromHttpUrl(MAVEN_SEARCH_URL)
                    .queryParam("q", "id:\"" + packageCoordinate + "\"")
                    .queryParam("rows", 1)
                    .queryParam("wt", "json")
                    .build()
                    .encode()
                    .toUriString();
            ResponseEntity<String> response = registryClient.getRestTemplate().getForEntity(url, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                return null;
            }
            JSONObject root = JSON.parseObject(response.getBody());
            JSONObject responseObj = root.getJSONObject("response");
            if (responseObj == null) {
                return null;
            }
            JSONArray docs = responseObj.getJSONArray("docs");
            if (docs == null || docs.isEmpty()) {
                return null;
            }
            JSONObject doc = docs.getJSONObject(0);
            return doc != null ? doc.getString("latestVersion") : null;
        } catch (Exception ex) {
            log.debug("Maven latest version lookup failed for {}: {}", packageCoordinate, ex.getMessage());
            return null;
        }
    }

    private String normalizeEcosystem(String ecosystem) {
        if (!StringUtils.hasText(ecosystem) || "all".equalsIgnoreCase(ecosystem.trim())) {
            return "all";
        }
        return EcosystemNormalizer.toOsv(ecosystem);
    }

    private List<ComponentRiskPackageDTO> resolvePackages(String keyword, String ecosystem, List<String> warnings) {
        List<ComponentRiskPackageDTO> packages = new ArrayList<ComponentRiskPackageDTO>();
        if ("all".equals(ecosystem) && queryExecutor != null) {
            List<String> syncWarnings = Collections.synchronizedList(warnings);
            Future<List<ComponentRiskPackageDTO>> mavenFuture = queryExecutor.submit(new Callable<List<ComponentRiskPackageDTO>>() {
                @Override
                public List<ComponentRiskPackageDTO> call() {
                    return searchMaven(keyword, syncWarnings);
                }
            });
            Future<List<ComponentRiskPackageDTO>> npmFuture = queryExecutor.submit(new Callable<List<ComponentRiskPackageDTO>>() {
                @Override
                public List<ComponentRiskPackageDTO> call() {
                    return searchNpm(keyword, syncWarnings);
                }
            });
            packages.addAll(awaitPackageSearch(mavenFuture, "Maven", warnings));
            packages.addAll(awaitPackageSearch(npmFuture, "npm", warnings));
        } else {
            if ("Maven".equals(ecosystem) || "all".equals(ecosystem)) {
                packages.addAll(searchMaven(keyword, warnings));
            }
            if ("npm".equals(ecosystem) || "all".equals(ecosystem)) {
                packages.addAll(searchNpm(keyword, warnings));
            }
        }

        if (packages.isEmpty()) {
            packages.addAll(buildFallbackPackages(keyword, ecosystem));
        }

        if (packages.size() > MAX_PACKAGES) {
            warnings.add("匹配组件过多，仅展示前 " + MAX_PACKAGES + " 个，请使用更精确的组件名");
            return new ArrayList<ComponentRiskPackageDTO>(packages.subList(0, MAX_PACKAGES));
        }
        return packages;
    }

    private List<ComponentRiskPackageDTO> awaitPackageSearch(
            Future<List<ComponentRiskPackageDTO>> future, String label, List<String> warnings) {
        try {
            List<ComponentRiskPackageDTO> result = future.get(8000, TimeUnit.MILLISECONDS);
            return result != null ? result : Collections.<ComponentRiskPackageDTO>emptyList();
        } catch (Exception ex) {
            log.warn("{} package search parallel task failed: {}", label, ex.getMessage());
            warnings.add(label + " 组件索引查询超时或失败");
            return Collections.emptyList();
        }
    }

    private List<ComponentRiskPackageDTO> buildFallbackPackages(String keyword, String ecosystem) {
        List<ComponentRiskPackageDTO> fallback = new ArrayList<ComponentRiskPackageDTO>();
        String normalized = keyword.trim();
        if ("Maven".equals(ecosystem) || "all".equals(ecosystem)) {
            if (normalized.contains(":")) {
                fallback.add(buildPackage("Maven", normalized, null));
            } else {
                fallback.add(buildPackage("Maven", normalized, null));
            }
        }
        if ("npm".equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage("npm", normalized, null));
        }
        if (EcosystemNormalizer.PYPI.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.PYPI, normalized, null));
        }
        if (EcosystemNormalizer.PACKAGIST.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.PACKAGIST, normalized, null));
        }
        if (EcosystemNormalizer.GO.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.GO, normalized, null));
        }
        if (EcosystemNormalizer.CRATES_IO.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.CRATES_IO, normalized, null));
        }
        if (EcosystemNormalizer.RUBYGEMS.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.RUBYGEMS, normalized, null));
        }
        if (EcosystemNormalizer.NUGET.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.NUGET, normalized, null));
        }
        if (EcosystemNormalizer.PUB.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.PUB, normalized, null));
        }
        if (EcosystemNormalizer.COCOAPODS.equals(ecosystem) || "all".equals(ecosystem)) {
            fallback.add(buildPackage(EcosystemNormalizer.COCOAPODS, normalized, null));
        }
        return fallback;
    }

    private List<ComponentRiskPackageDTO> searchMaven(String keyword, List<String> warnings) {
        try {
            String url = UriComponentsBuilder.fromHttpUrl(MAVEN_SEARCH_URL)
                    .queryParam("q", keyword)
                    .queryParam("rows", MAX_PACKAGES)
                    .queryParam("wt", "json")
                    .build()
                    .encode()
                    .toUriString();
            ResponseEntity<String> response = registryClient.getRestTemplate().getForEntity(url, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                warnings.add("Maven 组件索引查询失败: HTTP " + response.getStatusCodeValue());
                return Collections.emptyList();
            }
            JSONObject root = JSON.parseObject(response.getBody());
            JSONObject responseObj = root.getJSONObject("response");
            if (responseObj == null) {
                return Collections.emptyList();
            }
            JSONArray docs = responseObj.getJSONArray("docs");
            if (docs == null || docs.isEmpty()) {
                return Collections.emptyList();
            }
            List<ComponentRiskPackageDTO> packages = new ArrayList<ComponentRiskPackageDTO>();
            for (int i = 0; i < docs.size(); i++) {
                JSONObject doc = docs.getJSONObject(i);
                if (doc == null) {
                    continue;
                }
                String id = doc.getString("id");
                if (!StringUtils.hasText(id)) {
                    continue;
                }
                String latest = doc.getString("latestVersion");
                packages.add(buildPackage("Maven", id, latest));
            }
            return packages;
        } catch (RestClientException ex) {
            log.warn("Maven search failed for keyword={}: {}", keyword, ex.getMessage());
            warnings.add("Maven 组件索引暂不可用: " + ex.getMessage());
            return Collections.emptyList();
        }
    }

    private List<ComponentRiskPackageDTO> searchNpm(String keyword, List<String> warnings) {
        try {
            String url = NPM_SEARCH_URL + "?text=" + URLEncoder.encode(keyword, "UTF-8") + "&size=" + MAX_PACKAGES;
            ResponseEntity<String> response = registryClient.getRestTemplate().getForEntity(url, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                warnings.add("npm 组件索引查询失败: HTTP " + response.getStatusCodeValue());
                return Collections.emptyList();
            }
            JSONObject root = JSON.parseObject(response.getBody());
            JSONArray objects = root.getJSONArray("objects");
            if (objects == null || objects.isEmpty()) {
                return Collections.emptyList();
            }
            List<ComponentRiskPackageDTO> packages = new ArrayList<ComponentRiskPackageDTO>();
            for (int i = 0; i < objects.size(); i++) {
                JSONObject item = objects.getJSONObject(i);
                if (item == null) {
                    continue;
                }
                JSONObject pkg = item.getJSONObject("package");
                if (pkg == null) {
                    continue;
                }
                String name = pkg.getString("name");
                if (!StringUtils.hasText(name)) {
                    continue;
                }
                String version = pkg.getString("version");
                packages.add(buildPackage("npm", name, version));
            }
            return packages;
        } catch (Exception ex) {
            log.warn("npm search failed for keyword={}: {}", keyword, ex.getMessage());
            warnings.add("npm 组件索引暂不可用: " + ex.getMessage());
            return Collections.emptyList();
        }
    }

    private List<ComponentRiskFindingDTO> queryOsv(ComponentRiskPackageDTO pkg, String requestedVersion, List<String> warnings) {
        try {
            JSONObject body = new JSONObject();
            JSONObject packageObj = new JSONObject();
            packageObj.put("name", pkg.getPackageName());
            packageObj.put("ecosystem", pkg.getEcosystem());
            body.put("package", packageObj);
            if (StringUtils.hasText(requestedVersion)) {
                body.put("version", requestedVersion.trim());
            }

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            HttpEntity<String> entity = new HttpEntity<String>(body.toJSONString(), headers);

            ResponseEntity<String> response = restTemplate.postForEntity(OSV_QUERY_URL, entity, String.class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                warnings.add("OSV 查询失败 (" + pkg.getPackageName() + "): HTTP " + response.getStatusCodeValue());
                return Collections.emptyList();
            }
            JSONObject root = JSON.parseObject(response.getBody());
            JSONArray vulns = root.getJSONArray("vulns");
            if (vulns == null || vulns.isEmpty()) {
                return Collections.emptyList();
            }

            List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
            for (int i = 0; i < vulns.size(); i++) {
                JSONObject vuln = vulns.getJSONObject(i);
                if (vuln == null) {
                    continue;
                }
                ComponentRiskFindingDTO finding = mapOsvVuln(vuln, pkg, warnings);
                if (finding != null) {
                    findings.add(finding);
                }
            }
            return findings;
        } catch (RestClientException ex) {
            log.warn("OSV query failed for {}:{} - {}", pkg.getEcosystem(), pkg.getPackageName(), ex.getMessage());
            warnings.add("OSV 查询失败 (" + pkg.getPackageName() + "): " + ex.getMessage());
            return Collections.emptyList();
        }
    }

    private ComponentRiskFindingDTO mapOsvVuln(JSONObject vuln, ComponentRiskPackageDTO pkg, List<String> warnings) {
        String vulnId = vuln.getString("id");
        if (!StringUtils.hasText(vulnId)) {
            return null;
        }
        ComponentRiskFindingDTO dto = new ComponentRiskFindingDTO();
        dto.setEcosystem(pkg.getEcosystem());
        dto.setPackageName(pkg.getPackageName());
        dto.setVulnId(vulnId);
        dto.setSummary(firstNonBlank(vuln.getString("summary"), vuln.getString("details")));
        dto.setPublished(vuln.getString("published"));
        dto.setDetailsUrl("https://osv.dev/vulnerability/" + urlEncodePath(vulnId));
        dto.setSeverity(mapSeverity(vuln));
        dto.setCvssScore(OsvVulnJsonMapper.extractCvssScore(vuln));
        dto.setCveIds(extractCveIds(vuln));
        List<String> affectedVersions = OsvAffectedVersionParser.extractFromVulnForPackage(
                vuln, pkg.getEcosystem(), pkg.getPackageName());
        dto.setAffectedVersions(affectedVersions);
        if (affectedVersions.size() >= 48) {
            warnings.add("漏洞 " + vulnId + " 的受影响版本信息过多，展示可能不完整");
        }
        return dto;
    }

    private String mapSeverity(JSONObject vuln) {
        JSONObject dbSpecific = vuln.getJSONObject("database_specific");
        if (dbSpecific != null && StringUtils.hasText(dbSpecific.getString("severity"))) {
            return normalizeSeverityLabel(dbSpecific.getString("severity"));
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

    private double parseScore(String score) {
        try {
            return Double.parseDouble(score.trim());
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    private String cvssScoreToLabel(double score) {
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

    private String normalizeSeverityLabel(String severity) {
        return severity.trim().toUpperCase(Locale.ROOT);
    }

    private List<String> extractCveIds(JSONObject vuln) {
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
        return new ArrayList<String>(cveIds);
    }

    private ComponentRiskPackageDTO buildPackage(String ecosystem, String name, String version) {
        ComponentRiskPackageDTO dto = new ComponentRiskPackageDTO();
        dto.setEcosystem(ecosystem);
        dto.setPackageName(name);
        dto.setLatestVersion(version);
        return dto;
    }

    private String firstNonBlank(String first, String second) {
        if (StringUtils.hasText(first)) {
            return first.trim();
        }
        if (StringUtils.hasText(second)) {
            String value = second.trim();
            return value.length() > 500 ? value.substring(0, 500) + "…" : value;
        }
        return "";
    }

    private String urlEncodePath(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (Exception ex) {
            return value;
        }
    }
}
