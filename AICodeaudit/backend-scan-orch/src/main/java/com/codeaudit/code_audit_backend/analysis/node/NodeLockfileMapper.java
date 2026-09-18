package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Maps worker lockfile facts to SCA {@link ResolvedDependency} with ecosystem npm.
 * Never uses NODE_SAST as an SCA engine code.
 */
public final class NodeLockfileMapper {

    public static final String ECOSYSTEM_NPM = "npm";
    public static final String RESOLUTION_SOURCE = "node-worker-lockfile";

    private NodeLockfileMapper() {
    }

    @SuppressWarnings("unchecked")
    public static List<ResolvedDependency> fromFacts(Map<String, Object> facts) {
        if (facts == null) {
            return Collections.emptyList();
        }
        Object projectObj = facts.get("project");
        if (!(projectObj instanceof Map)) {
            return Collections.emptyList();
        }
        Object raw = ((Map<?, ?>) projectObj).get("lockfileDependencies");
        if (!(raw instanceof List)) {
            return Collections.emptyList();
        }
        List<ResolvedDependency> out = new ArrayList<ResolvedDependency>();
        for (Object item : (List<?>) raw) {
            if (!(item instanceof Map)) {
                continue;
            }
            Map<String, Object> row = (Map<String, Object>) item;
            String name = text(row.get("name"));
            String version = text(row.get("version"));
            String ecosystem = text(row.get("ecosystem"));
            if (!StringUtils.hasText(name) || !StringUtils.hasText(version)) {
                continue;
            }
            if (StringUtils.hasText(ecosystem) && !ECOSYSTEM_NPM.equalsIgnoreCase(ecosystem)) {
                continue;
            }
            out.add(ResolvedDependency.builder()
                    .ecosystem(ECOSYSTEM_NPM)
                    .packageName(name)
                    .version(version)
                    .scope("runtime")
                    .sourcePath("package-lock.json")
                    .direct(true)
                    .versionResolved(true)
                    .resolutionConfidence("high")
                    .resolutionSource(RESOLUTION_SOURCE)
                    .build());
        }
        return out;
    }

    public static List<ResolvedDependency> mergeNpm(List<ResolvedDependency> extracted,
                                                    List<ResolvedDependency> workerLockfile) {
        List<ResolvedDependency> result = new ArrayList<ResolvedDependency>();
        java.util.LinkedHashMap<String, ResolvedDependency> byKey =
                new java.util.LinkedHashMap<String, ResolvedDependency>();
        if (extracted != null) {
            for (ResolvedDependency dep : extracted) {
                if (dep != null) {
                    byKey.put(dep.dedupeKey(), dep);
                }
            }
        }
        if (workerLockfile != null) {
            for (ResolvedDependency dep : workerLockfile) {
                if (dep == null || !ECOSYSTEM_NPM.equalsIgnoreCase(dep.getEcosystem())) {
                    continue;
                }
                if (!byKey.containsKey(dep.dedupeKey())) {
                    byKey.put(dep.dedupeKey(), dep);
                }
            }
        }
        result.addAll(byKey.values());
        return result;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value).trim();
    }
}
