package com.codeaudit.code_audit_backend.analysis.php;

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
 * PHP 图候选生成器（M-G3）。
 *
 * <p>只从现有 :Method/CALLS 结构图筛出潜在 Sink 方法，绝不在图层做值流判定。
 * 候选为空时由 Worker 走完整 PHP 分析，保证首次构图和图不完整时不损失召回率。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PhpGraphCandidateService {

    public static final int MAX_CANDIDATES = 2000;
    private static final Pattern METHOD_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");

    private final Neo4jService neo4jService;
    private final SastRuleService sastRuleService;

    public List<String> collectCandidateSinkMethods(Long projectId) {
        if (projectId == null) {
            return Collections.emptyList();
        }
        Set<String> enabledRuleCodes = enabledRuleCodes();
        Set<String> methodNames = sinkMethodNames(enabledRuleCodes);
        if (methodNames.isEmpty()) {
            return Collections.emptyList();
        }

        // 并集口径：sink 调用点所在方法（caller）才是 worker finding.logicalId 的口径——
        // 2026-10-08 漏检根因：旧口径（sink 名方法）与 finding 所在方法不一致，
        // 图常在后 filterGraphCandidates 白名单误删 13/14 漏检（项目 64 实证）。
        // CALL{} 包裹使 ORDER BY/LIMIT 作用于并集整体
        String cypher = "CALL { "
                + "MATCH (m:Method {projectId: $projectId}) "
                + "WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                + "AND toLower(m.name) IN $methodNames "
                + "RETURN DISTINCT coalesce(m.logicalId, m.id) AS logicalId "
                + "UNION "
                + "MATCH (caller:Method {projectId: $projectId})-[r:CALLS]->(callee:Method) "
                + "WHERE coalesce(caller.pendingGraphBuildNew, false) = false "
                + "AND toLower(callee.name) IN $methodNames "
                + "RETURN DISTINCT coalesce(caller.logicalId, caller.id) AS logicalId "
                + "} RETURN logicalId ORDER BY logicalId LIMIT " + MAX_CANDIDATES;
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
            log.debug("[PHP_GRAPH] candidate sinks projectId={} names={} candidates={}",
                    projectId, methodNames.size(), result.size());
            return result;
        } catch (RuntimeException error) {
            // 图候选是召回优化，不应让 Worker 主链因 Neo4j 查询短暂失败而降级。
            log.warn("[PHP_GRAPH] candidate 查询失败，回退 Worker 完整验证 projectId={} reason={}",
                    projectId, error.getMessage());
            return Collections.emptyList();
        }
    }

    private Set<String> enabledRuleCodes() {
        try {
            List<SastRule> rules = sastRuleService.getRulesByLanguage("php");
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
            log.debug("[PHP_GRAPH] PHP 规则读取失败，候选使用内置 Sink 集合 reason={}", error.getMessage());
            return Collections.emptySet();
        }
    }

    private Set<String> sinkMethodNames(Set<String> enabledRuleCodes) {
        Set<String> result = new LinkedHashSet<String>();
        for (String[] definition : PhpSastRuleConfigMigration.PHP_RULES) {
            if (definition.length < 5 || !"TAINT".equalsIgnoreCase(definition[2])) {
                continue;
            }
            if (!enabledRuleCodes.isEmpty()
                    && !enabledRuleCodes.contains(definition[0].toLowerCase(Locale.ROOT))) {
                continue;
            }
            Matcher matcher = METHOD_NAME.matcher(definition[4]);
            while (matcher.find()) {
                String token = matcher.group();
                // 规则描述中的自然语言词不应成为候选；只保留常见 PHP 调用名，
                // 以及 ::/-> 右侧的方法名。
                if (token.length() < 2 || containsChinese(token)
                        || isDescriptionToken(token)) {
                    continue;
                }
                result.add(token.toLowerCase(Locale.ROOT));
            }
        }
        return result;
    }

    private static boolean containsChinese(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) >= '\u4e00' && value.charAt(i) <= '\u9fff') {
                return true;
            }
        }
        return false;
    }

    private static boolean isDescriptionToken(String token) {
        String lower = token.toLowerCase(Locale.ROOT);
        return "php".equals(lower) || "raw".equals(lower) || "url".equals(lower)
                || "sql".equals(lower) || "controller".equals(lower)
                || "string".equals(lower) || "mode".equals(lower)
                || "curLOPT".toLowerCase(Locale.ROOT).equals(lower);
    }
}
