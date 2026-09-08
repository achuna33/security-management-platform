package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Component
@Slf4j
public class IncrementalSastFilter {

    public Map<Long, List<Map<String, Object>>> filterByImpact(
            Map<Long, List<Map<String, Object>>> resultMap,
            IncrementalScanPlan plan) {
        if (resultMap == null || resultMap.isEmpty() || plan == null || !plan.isIncremental()) {
            return resultMap;
        }
        Set<String> impactMethods = plan.safeImpactMethodIds();
        Set<String> impactClasses = plan.safeImpactClassNames();
        if (impactMethods.isEmpty() && impactClasses.isEmpty()) {
            return resultMap;
        }

        Map<Long, List<Map<String, Object>>> filtered = new HashMap<Long, List<Map<String, Object>>>();
        int before = 0;
        int after = 0;
        for (Map.Entry<Long, List<Map<String, Object>>> entry : resultMap.entrySet()) {
            List<Map<String, Object>> rows = entry.getValue();
            if (rows == null) {
                continue;
            }
            before += rows.size();
            List<Map<String, Object>> kept = new ArrayList<Map<String, Object>>();
            for (Map<String, Object> row : rows) {
                if (chainTouchesImpact(row, impactMethods, impactClasses)) {
                    kept.add(row);
                }
            }
            after += kept.size();
            if (!kept.isEmpty()) {
                filtered.put(entry.getKey(), kept);
            }
        }
        log.info("增量 SAST 链过滤 chainsBefore={} chainsAfter={} impactMethods={}",
                before, after, impactMethods.size());
        return filtered;
    }

    private boolean chainTouchesImpact(Map<String, Object> row,
                                       Set<String> impactMethods,
                                       Set<String> impactClasses) {
        Object relObj = row.get("relationship");
        if (!(relObj instanceof String) || !StringUtils.hasText((String) relObj)) {
            return false;
        }
        String[] vars = ((String) relObj).split("->");
        for (String var : vars) {
            Object nodeObj = row.get(var);
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            Object propsObj = ((Map<?, ?>) nodeObj).get("properties");
            if (!(propsObj instanceof Map)) {
                continue;
            }
            Map<?, ?> props = (Map<?, ?>) propsObj;
            Object id = props.get("id");
            if (id != null && impactMethods.contains(String.valueOf(id))) {
                return true;
            }
            Object logicalId = props.get("logicalId");
            if (logicalId != null && impactMethods.contains(String.valueOf(logicalId))) {
                return true;
            }
            Object className = props.get("className");
            if (className != null && classTouchesImpact(String.valueOf(className), impactClasses)) {
                return true;
            }
        }
        return false;
    }

    private boolean classTouchesImpact(String className, Set<String> impactClasses) {
        if (!StringUtils.hasText(className) || impactClasses.isEmpty()) {
            return false;
        }
        for (String impact : impactClasses) {
            if (className.equals(impact) || className.startsWith(impact + "$")) {
                return true;
            }
        }
        return false;
    }

    public boolean vulnerabilityInImpactZone(String file, IncrementalScanPlan plan) {
        if (plan == null || !plan.isIncremental()) {
            return true;
        }
        if (!StringUtils.hasText(file)) {
            return false;
        }
        for (String changed : plan.safeAffectedFiles()) {
            if (ArtifactPathNormalizer.pathsMatch(file, changed)) {
                return true;
            }
        }
        String className = file.replace('/', '.');
        if (className.endsWith(".java")) {
            className = className.substring(0, className.length() - 5);
        }
        return plan.safeImpactClassNames().contains(className)
                || classNameTouchesImpact(className, plan.safeImpactClassNames());
    }

    private boolean classNameTouchesImpact(String className, Set<String> impactClasses) {
        for (String impact : impactClasses) {
            if (className.equals(impact) || className.startsWith(impact + ".")
                    || className.startsWith(impact + "$")) {
                return true;
            }
        }
        return false;
    }
}
