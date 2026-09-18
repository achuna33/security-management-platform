package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Node 图候选：只从已有 :Method/CALLS 筛潜在 Sink，不做值流。
 * 空结果时 Worker 全量分析（首次构图不丢召回）。非空时引擎把 maxCallDepth 升到 12。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class NodeGraphCandidateService {

    public static final int MAX_CANDIDATES = 2000;
    public static final int DEEP_CALL_DEPTH = 12;
    private static final Pattern METHOD_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");

    private final Neo4jService neo4jService;
    private final SastRuleService sastRuleService;

    public List<String> collectCandidateSinkMethods(Long projectId) {
        if (projectId == null) {
            return Collections.emptyList();
        }
        Set<String> methodNames = sinkMethodNames(enabledRuleCodes());
        if (methodNames.isEmpty()) {
            return Collections.emptyList();
        }
        String cypher = "MATCH (m:Method {projectId: $projectId}) "
                + "WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND toLower(m.name) IN $methodNames "
                + "RETURN DISTINCT coalesce(m.logicalId, m.id) AS logicalId "
                + "ORDER BY logicalId LIMIT " + MAX_CANDIDATES;
        Map<String, Object> params = new java.util.HashMap<String, Object>();
        params.put("projectId", projectId);
        params.put("methodNames", new ArrayList<String>(methodNames));
        try {
            List<Map<String, Object>> rows = neo4jService.executeQuery(cypher, params);
            List<String> result = new ArrayList<String>();
            if (rows != null) {
                for (Map<String, Object> row : rows) {
                    Object value = row != null ? row.get("logicalId") : null;
                    if (value != null && StringUtils.hasText(String.valueOf(value))) {
                        result.add(String.valueOf(value));
                    }
                }
            }
            log.debug("[NODE_GRAPH] candidate sinks projectId={} names={} candidates={}",
                    projectId, methodNames.size(), result.size());
            return result;
        } catch (RuntimeException error) {
            log.warn("[NODE_GRAPH] candidate 查询失败，回退完整分析 projectId={} reason={}",
                    projectId, error.getMessage());
            return Collections.emptyList();
        }
    }

    Set<String> sinkMethodNames(Set<String> enabledRuleCodes) {
        Set<String> result = new LinkedHashSet<String>();
        for (String[] definition : NodeSastRuleConfigMigration.NODE_RULES) {
            if (definition.length < 5 || !"TAINT".equalsIgnoreCase(definition[2])) {
                continue;
            }
            if (enabledRuleCodes != null && !enabledRuleCodes.isEmpty()
                    && !enabledRuleCodes.contains(definition[0].toLowerCase(Locale.ROOT))) {
                continue;
            }
            Matcher matcher = METHOD_NAME.matcher(definition[4]);
            while (matcher.find()) {
                String token = matcher.group().toLowerCase(Locale.ROOT);
                if (token.length() < 2 || isDescriptionToken(token)) {
                    continue;
                }
                result.add(token);
            }
        }
        return result;
    }

    private Set<String> enabledRuleCodes() {
        try {
            List<SastRule> rules = sastRuleService.getRulesByLanguage("javascript");
            if (rules == null || rules.isEmpty()) {
                return Collections.emptySet();
            }
            Set<String> result = new HashSet<String>();
            for (SastRule rule : rules) {
                if (rule != null && rule.isEnabled() && StringUtils.hasText(rule.getRuleName())) {
                    result.add(rule.getRuleName().toLowerCase(Locale.ROOT));
                }
            }
            return result;
        } catch (Exception error) {
            log.debug("[NODE_GRAPH] 规则读取失败，使用内置 Sink 名 reason={}", error.getMessage());
            return Collections.emptySet();
        }
    }

    static boolean isDescriptionToken(String token) {
        String lower = token.toLowerCase(Locale.ROOT);
        return "child".equals(lower) || "process".equals(lower) || "string".equals(lower)
                || "concat".equals(lower) || "mongodb".equals(lower) || "node".equals(lower)
                || "serialize".equals(lower) || "handlebars".equals(lower)
                || "constructor".equals(lower) || "prototype".equals(lower);
    }
}
