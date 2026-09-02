package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.component.DependencyExtractionResult;
import com.codeaudit.code_audit_backend.component.DependencyExtractor;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Component
public class AuthorizationDependencyBypassAnalyzer implements SecurityAgentAnalyzer {

    private static final int MAX_CANDIDATES = 20;
    private static final Set<String> AUTH_DEPENDENCY_MARKERS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(
                    "spring-security", "org.springframework.security", "shiro",
                    "jjwt", "java-jwt", "nimbus-jose-jwt", "oauth", "oidc",
                    "keycloak", "pac4j", "sa-token", "satoken", "hutool-jwt",
                    "jose4j", "passport", "jsonwebtoken", "spring-security-oauth",
                    "spring-security-oauth2", "saml", "csrf", "auth0", "identitymodel",
                    "next-auth", "express-jwt", "koa-jwt", "passport-jwt", "node-jose",
                    "pyjwt", "python-jose", "authlib", "flask-login", "django-allauth",
                    "django-oauth-toolkit", "devise", "omniauth", "doorkeeper",
                    "casbin", "go-oidc", "goth", "identityserver", "openidconnect",
                    "aspnetcore.authentication", "firebase-admin")));
    private static final String[] AUTH_BYPASS_FINDING_MARKERS = {
            "bypass", "authentication bypass", "authorization bypass",
            "access control", "privilege escalation", "signature verification bypass",
            "token verification bypass", "claim validation missing", "auth bypass",
            "permit all", "unrestricted", "unauthenticated", "session fixation"
    };
    private static final String[] AUTH_USAGE_MARKERS = {
            "@preauthorize", "@postauthorize", "@secured", "@rolesallowed",
            "securityfilterchain", "onceperrequestfilter", "handlerinterceptor",
            "authorizationmanager", "authentication", "authorization",
            "jwt", "token", "signature", "claim", "oauth", "oidc", "saml",
            "shiro", "keycloak", "sa-token", "satoken", "passport", "nextauth",
            "flask_login", "django.contrib.auth", "authlib", "casbin", "openidconnect"
    };
    private static final int MAX_USAGE_LOCATIONS = 5;
    private static final int MAX_SUMMARIES = 5;
    private static final String QUERY_KEY = "AUTHZ_DEPENDENCY_BYPASS";

    private final DependencyExtractor dependencyExtractor;
    private final ComponentRiskService componentRiskService;

    public AuthorizationDependencyBypassAnalyzer(DependencyExtractor dependencyExtractor,
                                                 ComponentRiskService componentRiskService) {
        this.dependencyExtractor = dependencyExtractor;
        this.componentRiskService = componentRiskService;
    }

    @Override
    public String module() {
        return SecurityAgentModules.AUTHZ;
    }

    @Override
    public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) throws Exception {
        if (context == null || context.getArtifactPath() == null) {
            return Collections.emptyList();
        }
        DependencyExtractionResult extraction = dependencyExtractor.extract(context.getArtifactPath());
        if (extraction == null || extraction.getDependencies() == null
                || extraction.getDependencies().isEmpty()) {
            return Collections.emptyList();
        }
        List<SecurityAgentSourceReader.SourceFile> sources = readSources(context.getArtifactPath());
        List<SecurityAgentCandidate> findings = new ArrayList<SecurityAgentCandidate>();
        Set<String> seen = new LinkedHashSet<String>();
        for (ResolvedDependency dep : prioritizedDependencies(extraction.getDependencies())) {
            if (findings.size() >= MAX_CANDIDATES) {
                break;
            }
            if (!isAuthDependency(dep)) {
                continue;
            }
            if (!isProductionScope(dep)) {
                continue;
            }
            List<ComponentRiskFindingDTO> matchedFindings = lookupAuthBypassFindings(dep);
            if (matchedFindings.isEmpty()) {
                continue;
            }
            List<ComponentRiskFindingDTO> filteredFindings = filterAuthBypassFindings(matchedFindings);
            if (filteredFindings.isEmpty()) {
                continue;
            }
            String dedupeKey = dep.getEcosystem() + "|" + dep.getPackageName() + "|" + dep.getVersion();
            if (!seen.add(dedupeKey)) {
                continue;
            }
            UsageMatch usageMatch = findAuthUsage(sources, dep);
            findings.add(buildCandidate(context, dep, filteredFindings, extraction.getWarnings(),
                    usageMatch));
        }
        return findings;
    }

    private List<ResolvedDependency> prioritizedDependencies(List<ResolvedDependency> dependencies) {
        List<ResolvedDependency> prioritized = new ArrayList<ResolvedDependency>(dependencies);
        prioritized.sort((a, b) -> {
            int directCompare = Boolean.compare(isDirect(b), isDirect(a));
            if (directCompare != 0) {
                return directCompare;
            }
            int versionCompare = Boolean.compare(isVersionResolved(b), isVersionResolved(a));
            if (versionCompare != 0) {
                return versionCompare;
            }
            String ap = a != null ? a.getPackageName() : "";
            String bp = b != null ? b.getPackageName() : "";
            return ap.compareToIgnoreCase(bp);
        });
        return prioritized;
    }

    private boolean isDirect(ResolvedDependency dep) {
        return dep != null && dep.isDirect();
    }

    private boolean isVersionResolved(ResolvedDependency dep) {
        return dep != null && dep.isVersionResolved();
    }

    private boolean isProductionScope(ResolvedDependency dep) {
        if (dep == null || !StringUtils.hasText(dep.getScope())) {
            return true;
        }
        String scope = dep.getScope().toLowerCase(Locale.ROOT);
        return !(scope.contains("test")
                || scope.contains("dev")
                || scope.contains("provided")
                || scope.contains("compileonly")
                || scope.contains("annotationprocessor"));
    }

    private List<ComponentRiskFindingDTO> lookupAuthBypassFindings(ResolvedDependency dep) {
        List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
        if (dep == null || !StringUtils.hasText(dep.getPackageName())) {
            return findings;
        }
        for (String packageCandidate : packageCandidates(dep)) {
            findings.addAll(componentRiskService.lookupPackageVulnerabilities(
                    dep.getEcosystem(), packageCandidate, dep.getVersion(), new ArrayList<String>()));
        }
        return findings;
    }

    private List<String> packageCandidates(ResolvedDependency dep) {
        LinkedHashSet<String> candidates = new LinkedHashSet<String>();
        if (dep == null || !StringUtils.hasText(dep.getPackageName())) {
            return new ArrayList<String>(candidates);
        }
        String packageName = dep.getPackageName().trim();
        candidates.add(packageName);
        if (packageName.contains(":")) {
            String[] parts = packageName.split(":");
            if (parts.length > 1 && StringUtils.hasText(parts[1])) {
                candidates.add(parts[1].trim());
            }
        }
        int slash = packageName.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < packageName.length()) {
            candidates.add(packageName.substring(slash + 1));
        }
        return new ArrayList<String>(candidates);
    }

    private List<ComponentRiskFindingDTO> filterAuthBypassFindings(List<ComponentRiskFindingDTO> findings) {
        Map<String, ComponentRiskFindingDTO> filtered = new LinkedHashMap<String, ComponentRiskFindingDTO>();
        for (ComponentRiskFindingDTO finding : findings) {
            if (finding == null) {
                continue;
            }
            String text = (safe(finding.getSummary()) + " " + safe(finding.getVulnId()) + " "
                    + String.join(" ", safeList(finding.getCveIds()))).toLowerCase(Locale.ROOT);
            if (containsAny(text, AUTH_BYPASS_FINDING_MARKERS)) {
                filtered.put(findingKey(finding), finding);
            }
        }
        return new ArrayList<ComponentRiskFindingDTO>(filtered.values());
    }

    private String findingKey(ComponentRiskFindingDTO finding) {
        if (finding == null) {
            return "";
        }
        if (StringUtils.hasText(finding.getVulnId())) {
            return finding.getVulnId().trim().toLowerCase(Locale.ROOT);
        }
        if (finding.getCveIds() != null && !finding.getCveIds().isEmpty()
                && StringUtils.hasText(finding.getCveIds().get(0))) {
            return finding.getCveIds().get(0).trim().toLowerCase(Locale.ROOT);
        }
        return (safe(finding.getPackageName()) + "|" + safe(finding.getSummary()))
                .toLowerCase(Locale.ROOT);
    }

    private UsageMatch findAuthUsage(List<SecurityAgentSourceReader.SourceFile> sources,
                                     ResolvedDependency dep) {
        String packageName = dep != null ? safe(dep.getPackageName()).toLowerCase(Locale.ROOT) : "";
        if (!StringUtils.hasText(packageName)) {
            return UsageMatch.none();
        }
        List<String> markers = new ArrayList<String>();
        for (String token : packageName.split("[^A-Za-z0-9]+")) {
            if (token.length() >= 4) {
                markers.add(token.toLowerCase(Locale.ROOT));
            }
        }
        markers.addAll(Arrays.asList(AUTH_USAGE_MARKERS));
        List<Map<String, Object>> locations = new ArrayList<Map<String, Object>>();
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            List<String> lines = source.getLines();
            for (int i = 0; i < lines.size(); i++) {
                String lower = lines.get(i).toLowerCase(Locale.ROOT);
                String marker = firstContainedMarker(lower, markers);
                if (marker != null) {
                    Map<String, Object> location = new LinkedHashMap<String, Object>();
                    location.put("filePath", source.getPath());
                    location.put("line", i + 1);
                    location.put("marker", marker);
                    locations.add(location);
                    if (locations.size() >= MAX_USAGE_LOCATIONS) {
                        return UsageMatch.of(locations);
                    }
                }
            }
        }
        return UsageMatch.of(locations);
    }

    private String firstContainedMarker(String value, List<String> markers) {
        if (value == null || markers == null) {
            return null;
        }
        for (String marker : markers) {
            if (StringUtils.hasText(marker) && value.contains(marker.toLowerCase(Locale.ROOT))) {
                return marker;
            }
        }
        return null;
    }

    private boolean isAuthDependency(ResolvedDependency dep) {
        if (dep == null || !StringUtils.hasText(dep.getPackageName())) {
            return false;
        }
        String value = dep.getPackageName().toLowerCase(Locale.ROOT);
        for (String marker : AUTH_DEPENDENCY_MARKERS) {
            if (value.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private SecurityAgentCandidate buildCandidate(SecurityAgentAnalysisContext context,
                                                  ResolvedDependency dep,
                                                  List<ComponentRiskFindingDTO> findings,
                                                  List<String> warnings,
                                                  UsageMatch usageMatch) {
        sortFindingsByRisk(findings);
        ComponentRiskFindingDTO top = findings.get(0);
        Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "dependency-authz-bypass", 1);
        evidence.put("dependencyEcosystem", dep.getEcosystem());
        evidence.put("dependencyPackage", dep.getPackageName());
        evidence.put("dependencyVersion", dep.getVersion());
        evidence.put("dependencyScope", dep.getScope());
        evidence.put("dependencySourcePath", dep.getSourcePath());
        evidence.put("dependencyDirect", dep.isDirect());
        evidence.put("dependencyVersionResolved", dep.isVersionResolved());
        evidence.put("dependencyResolutionConfidence", dep.getResolutionConfidence());
        evidence.put("dependencyResolutionSource", dep.getResolutionSource());
        evidence.put("authUsageMatched", usageMatch.isMatched());
        evidence.put("authUsageLocations", usageMatch.getLocations());
        evidence.put("matchedFindingCount", findings.size());
        evidence.put("matchedVulnIds", collectVulnIds(findings));
        evidence.put("matchedSummaries", collectSummaries(findings));
        evidence.put("warnings", warnings != null ? new ArrayList<String>(warnings) : Collections.<String>emptyList());
        evidence.put("vulnerabilitySeverity", top.getSeverity());
        evidence.put("vulnerabilityPublished", top.getPublished());
        evidence.put("vulnerabilityDetailsUrl", top.getDetailsUrl());
        evidence.put("riskClassifier", "auth-dependency-known-bypass");
        evidence.put("evidenceLevel", usageMatch.isMatched() ? SecurityAgentEvidenceLevel.E3.value()
                : SecurityAgentEvidenceLevel.E2.value());
        return SecurityAgentCandidateSupport.candidate(
                context,
                SecurityAgentModules.AUTHZ,
                QUERY_KEY,
                dep.getSourcePath(),
                1,
                dep.getPackageName() + "|" + dep.getVersion() + "|" + top.getVulnId(),
                "鉴权依赖存在已知绕过漏洞",
                severity(top.getSeverity()),
                usageMatch.isMatched() ? 0.91D : 0.82D,
                "依赖组件 " + dep.getPackageName() + "@" + dep.getVersion()
                        + " 命中已知鉴权绕过类漏洞，可能导致认证、授权或签名校验失效。",
                "升级到已修复版本，移除不必要的鉴权依赖，并复核相关 Filter、SecurityConfig 和 Token 验证配置。",
                evidence);
    }

    private List<SecurityAgentSourceReader.SourceFile> readSources(Path artifactPath) {
        try {
            return SecurityAgentSourceReader.read(artifactPath,
                    new LinkedHashSet<String>(Arrays.asList(
                            ".java", ".kt", ".groovy", ".js", ".jsx", ".ts", ".tsx",
                            ".py", ".rb", ".go", ".php", ".cs")),
                    4000, 2L * 1024L * 1024L);
        } catch (Exception ignored) {
            return Collections.emptyList();
        }
    }

    private String severity(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "HIGH";
        }
        String normalized = severity.trim().toUpperCase(Locale.ROOT);
        if ("CRITICAL".equals(normalized) || "HIGH".equals(normalized)
                || "MEDIUM".equals(normalized) || "LOW".equals(normalized)) {
            return normalized;
        }
        return "HIGH";
    }

    private List<String> collectVulnIds(List<ComponentRiskFindingDTO> findings) {
        LinkedHashSet<String> ids = new LinkedHashSet<String>();
        for (ComponentRiskFindingDTO finding : findings) {
            if (finding != null && StringUtils.hasText(finding.getVulnId())) {
                ids.add(finding.getVulnId());
            }
            if (finding != null && finding.getCveIds() != null) {
                ids.addAll(finding.getCveIds());
            }
        }
        return new ArrayList<String>(ids);
    }

    private List<String> collectSummaries(List<ComponentRiskFindingDTO> findings) {
        List<String> summaries = new ArrayList<String>();
        for (ComponentRiskFindingDTO finding : findings) {
            if (finding != null && StringUtils.hasText(finding.getSummary())) {
                summaries.add(finding.getSummary());
                if (summaries.size() >= MAX_SUMMARIES) {
                    break;
                }
            }
        }
        return summaries;
    }

    private void sortFindingsByRisk(List<ComponentRiskFindingDTO> findings) {
        if (findings == null || findings.size() <= 1) {
            return;
        }
        findings.sort((a, b) -> {
            int severityCompare = Integer.compare(severityRank(b), severityRank(a));
            if (severityCompare != 0) {
                return severityCompare;
            }
            int scoreCompare = Double.compare(cvssScore(b), cvssScore(a));
            if (scoreCompare != 0) {
                return scoreCompare;
            }
            return safe(a != null ? a.getVulnId() : "")
                    .compareToIgnoreCase(safe(b != null ? b.getVulnId() : ""));
        });
    }

    private int severityRank(ComponentRiskFindingDTO finding) {
        String severity = finding != null ? safe(finding.getSeverity()).toUpperCase(Locale.ROOT) : "";
        if ("CRITICAL".equals(severity)) {
            return 4;
        }
        if ("HIGH".equals(severity)) {
            return 3;
        }
        if ("MEDIUM".equals(severity)) {
            return 2;
        }
        if ("LOW".equals(severity)) {
            return 1;
        }
        return 0;
    }

    private double cvssScore(ComponentRiskFindingDTO finding) {
        return finding != null && finding.getCvssScore() != null
                ? finding.getCvssScore().doubleValue()
                : 0D;
    }

    private boolean containsAny(String value, String[] markers) {
        if (value == null || markers == null) {
            return false;
        }
        for (String marker : markers) {
            if (StringUtils.hasText(marker) && value.contains(marker.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private String safe(String value) {
        return value == null ? "" : value;
    }

    private List<String> safeList(List<String> values) {
        if (values == null) {
            return Collections.emptyList();
        }
        List<String> list = new ArrayList<String>();
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                list.add(value);
            }
        }
        return list;
    }

    private static final class UsageMatch {
        private final List<Map<String, Object>> locations;

        private UsageMatch(List<Map<String, Object>> locations) {
            this.locations = locations != null ? locations : Collections.<Map<String, Object>>emptyList();
        }

        private static UsageMatch none() {
            return new UsageMatch(Collections.<Map<String, Object>>emptyList());
        }

        private static UsageMatch of(List<Map<String, Object>> locations) {
            return new UsageMatch(locations);
        }

        private boolean isMatched() {
            return !locations.isEmpty();
        }

        private List<Map<String, Object>> getLocations() {
            return locations;
        }
    }
}
