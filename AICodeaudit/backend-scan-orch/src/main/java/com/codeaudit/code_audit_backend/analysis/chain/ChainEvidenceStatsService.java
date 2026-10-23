package com.codeaudit.code_audit_backend.analysis.chain;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 链证据指标看板服务（多语言链证据方案 PR-6 观测面）。
 * <p>
 * 方案 §8.2 口径的持久层聚合：有链率（vulnerabilities.call_graph=v2 / 带 paths[]）、
 * 链落库量与 entry/coverage 质量、同帧单节点链占比、信封体积分位。数据全部来自
 * MySQL（audit_chain / audit_chain_edge / vulnerabilities），进程重启不丢；
 * 运行时坏链率取 {@link com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter}
 * 的跳过计数（进程内累计）。供黑板总览与项目链看板消费。
 */
@Service
@RequiredArgsConstructor
public class ChainEvidenceStatsService {

    private static final String V2_SCHEMA_MARK = "worker-call-graph/v2";
    private static final String AI_PATHS_MARK = "\"paths\"";

    private final JdbcTemplate jdbcTemplate;

    /** 项目级链证据指标（projectId 为 null 时返回空结构）。 */
    public Map<String, Object> projectStats(Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (projectId == null) {
            body.put("projectId", null);
            return body;
        }
        body.put("projectId", projectId);

        // 有链率（v2 信封 / AI paths 可见）
        Map<String, Object> vulnerabilities = new LinkedHashMap<String, Object>();
        Long total = queryLong("SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ?", projectId);
        Long withV2 = queryLong(
                "SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ? AND call_graph LIKE ?",
                projectId, "%" + V2_SCHEMA_MARK + "%");
        Long withPaths = queryLong(
                "SELECT COUNT(*) FROM vulnerabilities WHERE project_id = ? AND call_graph LIKE ?",
                projectId, "%" + AI_PATHS_MARK + "%");
        vulnerabilities.put("total", total);
        vulnerabilities.put("withCallGraphV2", withV2);
        vulnerabilities.put("withAiPaths", withPaths);
        body.put("vulnerabilities", vulnerabilities);

        // 链落库量与质量
        Map<String, Object> chains = new LinkedHashMap<String, Object>();
        chains.put("rows", queryLong("SELECT COUNT(*) FROM audit_chain WHERE project_id = ?", projectId));
        chains.put("distinctChainIds", queryLong(
                "SELECT COUNT(DISTINCT chain_id) FROM audit_chain WHERE project_id = ?", projectId));
        chains.put("edges", queryLong(
                "SELECT COUNT(*) FROM audit_chain_edge e JOIN audit_chain c ON e.chain_entity_id = c.id "
                        + "WHERE c.project_id = ?", projectId));
        // 同帧单节点链（零边；G3 修复后被物化的形态）
        chains.put("singleFrame", queryLong(
                "SELECT COUNT(*) FROM audit_chain c WHERE c.project_id = ? AND NOT EXISTS "
                        + "(SELECT 1 FROM audit_chain_edge e WHERE e.chain_entity_id = c.id)", projectId));
        chains.put("entryTypes", distribution(
                "SELECT COALESCE(entry_type, 'UNKNOWN') k, COUNT(*) v FROM audit_chain "
                        + "WHERE project_id = ? GROUP BY k", projectId));
        chains.put("coverage", coverageDistribution(projectId));
        body.put("chains", chains);

        // 信封体积分位（v2 落库行；CHAR_LENGTH 按 UTF-16 字符近似字节足够看板口径）
        body.put("envelopeChars", lengthPercentiles(
                "SELECT CHAR_LENGTH(call_graph) FROM vulnerabilities "
                        + "WHERE project_id = ? AND call_graph IS NOT NULL", projectId));
        body.put("runtime", runtimeBlock());
        return body;
    }

    /** 全局链证据指标（黑板总览用）。 */
    public Map<String, Object> globalStats() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        Map<String, Object> vulnerabilities = new LinkedHashMap<String, Object>();
        vulnerabilities.put("total", queryLong("SELECT COUNT(*) FROM vulnerabilities"));
        vulnerabilities.put("withCallGraphV2", queryLong(
                "SELECT COUNT(*) FROM vulnerabilities WHERE call_graph LIKE ?", "%" + V2_SCHEMA_MARK + "%"));
        body.put("vulnerabilities", vulnerabilities);
        Map<String, Object> chains = new LinkedHashMap<String, Object>();
        chains.put("rows", queryLong("SELECT COUNT(*) FROM audit_chain"));
        chains.put("distinctChainIds", queryLong("SELECT COUNT(DISTINCT chain_id) FROM audit_chain"));
        chains.put("entryTypes", distribution(
                "SELECT COALESCE(entry_type, 'UNKNOWN') k, COUNT(*) v FROM audit_chain GROUP BY k", null));
        chains.put("coverage", coverageDistribution(null));
        body.put("chains", chains);
        body.put("runtime", runtimeBlock());
        return body;
    }

    /** 运行时块：adapter 坏链跳过计数（进程内累计，方案 §8.2 坏链率 <1% 门禁的观测位）。 */
    private Map<String, Object> runtimeBlock() {
        Map<String, Object> runtime = new LinkedHashMap<String, Object>();
        runtime.put("adapterSkippedChains", Long.valueOf(
                com.codeaudit.code_audit_backend.analysis.chain.adapter.WorkerChainAdapter.skippedChainCount()));
        return runtime;
    }

    private Map<String, Long> distribution(String sql, Long projectId) {
        Map<String, Long> out = new LinkedHashMap<String, Long>();
        List<Map<String, Object>> rows = projectId == null
                ? jdbcTemplate.queryForList(sql)
                : jdbcTemplate.queryForList(sql, projectId);
        for (Map<String, Object> row : rows) {
            Object key = row.get("k");
            Object value = row.get("v");
            out.put(key == null ? "UNKNOWN" : String.valueOf(key),
                    value instanceof Number ? Long.valueOf(((Number) value).longValue()) : Long.valueOf(0));
        }
        return out;
    }

    /** coverage_json 的 status 分布（LIKE 判别：MySQL/H2 双兼容；无 coverage 的行计入 MISSING）。 */
    private Map<String, Long> coverageDistribution(Long projectId) {
        String sql = "SELECT CASE "
                + "WHEN coverage_json LIKE '%BOUNDED%' THEN 'BOUNDED' "
                + "WHEN coverage_json LIKE '%COMPLETE%' THEN 'COMPLETE' "
                + "ELSE 'MISSING' END k, COUNT(*) v FROM audit_chain "
                + (projectId == null ? "" : "WHERE project_id = ? ")
                + "GROUP BY k";
        return distribution(sql, projectId);
    }

    private Map<String, Object> lengthPercentiles(String sql, Long projectId) {
        List<Long> lengths = new java.util.ArrayList<Long>();
        jdbcTemplate.query(sql, projectId == null ? new Object[0] : new Object[] { projectId }, rs -> {
            long value = rs.getLong(1);
            if (value > 0) {
                lengths.add(Long.valueOf(value));
            }
        });
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("count", Integer.valueOf(lengths.size()));
        if (lengths.isEmpty()) {
            out.put("avg", Long.valueOf(0));
            out.put("p95", Long.valueOf(0));
            out.put("max", Long.valueOf(0));
            return out;
        }
        java.util.Collections.sort(lengths);
        long sum = 0;
        for (Long length : lengths) {
            sum += length.longValue();
        }
        int p95Index = (int) Math.min(lengths.size() - 1,
                Math.ceil(lengths.size() * 0.95) - 1);
        out.put("avg", Long.valueOf(sum / lengths.size()));
        out.put("p95", lengths.get(p95Index));
        out.put("max", lengths.get(lengths.size() - 1));
        return out;
    }

    private Long queryLong(String sql, Object... args) {
        List<Long> rows;
        if (args == null || args.length == 0) {
            rows = jdbcTemplate.queryForList(sql, Long.class);
        } else {
            rows = jdbcTemplate.queryForList(sql, Long.class, args);
        }
        return rows.isEmpty() || rows.get(0) == null ? Long.valueOf(0) : rows.get(0);
    }

    /** 空指标骨架（看板占位用，避免 NPE）。 */
    public static Map<String, Object> emptyProjectStats(Long projectId) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", projectId);
        return body;
    }
}
