package com.codeaudit.code_audit_backend.analysis.php;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * php-facts-v1 JSON → {@link PhpFactsIndex} 导入（M1.5）。
 *
 * <p>只做结构性导入与统计，不做分析语义；图/漏洞语义分别由
 * {@code PhpCallGraphPersistenceService} 与 {@code PhpFindingPersistenceService} 承接。
 */
@Service
@Slf4j
public class PhpFactImportService {

    public PhpFactsIndex importFacts(Map<String, Object> facts) {
        if (facts == null || facts.isEmpty()) {
            throw new IllegalArgumentException("PHP Worker facts 为空");
        }
        if (facts.containsKey("businessRelationFacts")) {
            com.codeaudit.code_audit_backend.audit.ai.evidence.PhpAuthorizationFacts.decode(facts.get("businessRelationFacts"));
        }
        String schemaVersion = text(facts.get("schemaVersion"));
        if (!StringUtils.hasText(schemaVersion)) {
            throw new IllegalArgumentException("PHP Worker facts 缺少 schemaVersion");
        }
        if (!schemaVersion.startsWith("php-facts-v1")) {
            log.warn("[PHP_SAST] facts schema 版本非 v1 谱系，按 v1 兼容导入 schemaVersion={}", schemaVersion);
        }

        Map<String, Object> project = asMap(facts.get("project"));
        List<Map<String, Object>> symbols = mapList(facts.get("symbols"));
        List<Map<String, Object>> calls = mapList(facts.get("calls"));
        List<Map<String, Object>> routes = mapList(facts.get("routes"));
        List<Map<String, Object>> findings = mapList(facts.get("findings"));
        List<Map<String, Object>> parseErrors = mapList(facts.get("parseErrors"));

        List<Map<String, Object>> callables = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> symbol : symbols) {
            String kind = text(symbol.get("kind"));
            if (("method".equals(kind) || "function".equals(kind))
                    && StringUtils.hasText(text(symbol.get("logicalId")))) {
                callables.add(symbol);
            }
        }
        List<Map<String, Object>> resolved = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> call : calls) {
            if (StringUtils.hasText(text(call.get("callerLogicalId")))
                    && StringUtils.hasText(text(call.get("calleeLogicalId")))) {
                resolved.add(call);
            }
        }

        PhpFactsIndex index = PhpFactsIndex.builder()
                .rawFacts(facts)
                .schemaVersion(schemaVersion)
                .framework(project != null ? text(project.get("framework")) : null)
                .phpFileCount(project != null && project.get("phpFileCount") instanceof Number
                        ? ((Number) project.get("phpFileCount")).intValue() : 0)
                .callableSymbols(callables)
                .resolvedCalls(resolved)
                .allCalls(calls)
                .routes(routes)
                .findings(findings)
                .parseErrors(parseErrors)
                .build();

        log.info("[PHP_SAST] facts 导入完成 schema={} framework={} phpFiles={} symbols={} calls={}(resolved={}) "
                        + "routes={} findings={} parseErrors={}",
                schemaVersion, index.getFramework(), index.getPhpFileCount(),
                callables.size(), calls.size(), resolved.size(),
                routes.size(), findings.size(), index.parseErrorCount());
        return index;
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : null;
    }

    private static List<Map<String, Object>> mapList(Object value) {
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        if (value instanceof Iterable) {
            for (Object item : (Iterable<?>) value) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> row = (Map<String, Object>) item;
                    result.add(row);
                }
            }
        }
        return result;
    }
}
