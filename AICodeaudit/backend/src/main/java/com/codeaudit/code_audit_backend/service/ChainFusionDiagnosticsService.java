package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.analysis.chain.graph.Neo4jAdjacencyProvider;
import com.codeaudit.code_audit_backend.analysis.chain.store.ChainPersistenceStats;
import com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainFusionSettings;
import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 链融合诊断服务（TODO-153/PR-E，G5）：组装 mode/覆盖/缺失/身份未解析——
 * 排障不再靠猜（H1–H5 归因的数据面）。无数据返回零值不抛。
 * <ul>
 *   <li>chains：项目链计数（总数/按来源/有覆盖标注/按入口类型——轻量计数 + 上限 5000 的
 *       分组统计，避免大项目全表拉取）；</li>
 *   <li>verdicts：判定覆盖（有任意 verdict 的链数 = disposed）；</li>
 *   <li>persistence：进程内链落库分支计数（{@code ChainPersistenceStats}）；</li>
 *   <li>fusion：近 7 天 CHAIN_* 事件聚合（missingSast/identityUnresolved/degraded 计数）；</li>
 *   <li>recentEvents：近 7 天 CHAIN_* 事件类型分布。</li>
 * </ul>
 */
@Slf4j
@Service
public class ChainFusionDiagnosticsService {

    /** 分组统计护栏：超大项目不逐行拉取（计数走 count 查询，分组走前 5000 行）。 */
    private static final int GROUP_STATS_MAX_ROWS = 5000;

    @Autowired(required = false)
    private ChainFusionSettings chainFusionSettings;
    @Autowired(required = false)
    private ObjectProvider<Neo4jAdjacencyProvider> graphAdjacencyProvider;
    @Autowired(required = false)
    private AuditChainRepository auditChainRepository;
    @Autowired(required = false)
    private ChainPersistenceStats chainPersistenceStats;
    @Autowired(required = false)
    private JdbcTemplate jdbcTemplate;

    /** 诊断载荷（projectId 可空=全局计数口径）。 */
    public Map<String, Object> diagnostics(Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("mode", chainFusionSettings != null ? chainFusionSettings.mode().name() : "UNKNOWN");
        body.put("injectionEnabled", Boolean.valueOf(chainFusionSettings != null
                && chainFusionSettings.injectionEnabled()));
        body.put("enumSource", chainFusionSettings != null ? chainFusionSettings.enumSource() : "INJECT");
        body.put("adjacencyAvailable", Boolean.valueOf(adjacencyAvailable()));
        body.put("projectId", projectId);
        body.put("chains", chainsBlock(projectId));
        body.put("verdicts", verdictsBlock(projectId));
        body.put("persistence", chainPersistenceStats != null
                ? chainPersistenceStats.snapshot() : emptyLongBlock());
        body.put("fusion", fusionBlock(projectId));
        body.put("recentEvents", recentEvents(projectId));
        return body;
    }

    private boolean adjacencyAvailable() {
        if (graphAdjacencyProvider == null) {
            return false;
        }
        try {
            return graphAdjacencyProvider.getIfAvailable() != null;
        } catch (Exception e) {
            log.warn("邻接可用性探测失败，按不可用计：{}", e.getMessage());
            return false;
        }
    }

    private Map<String, Object> chainsBlock(Long projectId) {
        Map<String, Object> chains = new LinkedHashMap<String, Object>();
        if (auditChainRepository == null || projectId == null) {
            chains.put("total", Long.valueOf(auditChainRepository == null ? 0
                    : auditChainRepository.count()));
            chains.put("bounded", Long.valueOf(0));
            chains.put("bySource", new HashMap<String, Object>());
            chains.put("byEntryType", new HashMap<String, Object>());
            return chains;
        }
        chains.put("total", Long.valueOf(auditChainRepository.countByProjectId(projectId)));
        chains.put("bounded", Long.valueOf(
                auditChainRepository.countByProjectIdAndCoverageJsonIsNotNull(projectId)));
        Map<String, Object> bySource = new LinkedHashMap<String, Object>();
        for (String source : new String[] {"SAST", "LLM", "HYBRID"}) {
            bySource.put(source, Long.valueOf(
                    auditChainRepository.countByProjectIdAndSource(projectId, source)));
        }
        chains.put("bySource", bySource);
        // 入口类型分组：单条 group-by（免全表拉取；异常置空不抛）
        Map<String, Object> byEntryType = new LinkedHashMap<String, Object>();
        try {
            if (jdbcTemplate != null && projectId != null) {
                List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                        "select coalesce(entry_type, 'UNKNOWN') as entry_type, count(*) as cnt "
                                + "from audit_chain where project_id = ? group by 1 order by 2 desc "
                                + "limit " + GROUP_STATS_MAX_ROWS, projectId);
                for (Map<String, Object> row : rows) {
                    byEntryType.put(String.valueOf(row.get("entry_type")),
                            ((Number) row.get("cnt")).longValue());
                }
            }
        } catch (Exception e) {
            log.warn("入口类型分组统计失败（置空）：{}", e.getMessage());
        }
        chains.put("byEntryType", byEntryType);
        return chains;
    }

    private Map<String, Object> verdictsBlock(Long projectId) {
        Map<String, Object> verdicts = new LinkedHashMap<String, Object>();
        long disposed = 0;
        try {
            if (jdbcTemplate != null && projectId != null) {
                disposed = jdbcTemplate.queryForObject(
                        "select count(distinct v.chain_entity_id) from audit_chain_verdict v "
                                + "join audit_chain c on c.id = v.chain_entity_id "
                                + "where c.project_id = ?", Long.class, projectId);
            } else if (jdbcTemplate != null) {
                disposed = jdbcTemplate.queryForObject(
                        "select count(distinct chain_entity_id) from audit_chain_verdict", Long.class);
            }
        } catch (Exception e) {
            log.warn("判定覆盖统计失败（置零）：{}", e.getMessage());
        }
        long total = 0;
        if (auditChainRepository != null) {
            total = projectId != null
                    ? auditChainRepository.countByProjectId(projectId)
                    : auditChainRepository.count();
        }
        verdicts.put("total", Long.valueOf(total));
        verdicts.put("disposed", Long.valueOf(disposed));
        verdicts.put("undisposed", Long.valueOf(Math.max(0, total - disposed)));
        return verdicts;
    }

    private Map<String, Object> fusionBlock(Long projectId) {
        Map<String, Object> fusion = new LinkedHashMap<String, Object>();
        fusion.put("missingSast", eventCount("CHAIN_ENUM_MISSING_SAST", projectId));
        fusion.put("identityUnresolved", eventDetailLikeCount(projectId,
                "IDENTITY_UNRESOLVED"));
        fusion.put("degraded", Long.valueOf(eventCount("CHAIN_FUSION_DEGRADED", projectId)
                + eventCount("CHAIN_FUSION_UNAVAILABLE", projectId)));
        return fusion;
    }

    private List<Map<String, Object>> recentEvents(Long projectId) {
        try {
            if (jdbcTemplate == null) {
                return java.util.Collections.emptyList();
            }
            if (projectId != null) {
                return jdbcTemplate.queryForList(
                        "select event_type, count(*) as cnt from ai_audit_logs "
                                + "where event_type like 'CHAIN_%' and project_id = ? "
                                + "and created_at > now() - interval 7 day group by 1 order by 1",
                        projectId);
            }
            return jdbcTemplate.queryForList(
                    "select event_type, count(*) as cnt from ai_audit_logs "
                            + "where event_type like 'CHAIN_%' "
                            + "and created_at > now() - interval 7 day group by 1 order by 1");
        } catch (Exception e) {
            log.warn("链融合事件聚合失败（置空）：{}", e.getMessage());
            return java.util.Collections.emptyList();
        }
    }

    private long eventCount(String eventType, Long projectId) {
        try {
            if (jdbcTemplate == null) {
                return 0;
            }
            if (projectId != null) {
                Long count = jdbcTemplate.queryForObject(
                        "select count(*) from ai_audit_logs where event_type = ? and project_id = ? "
                                + "and created_at > now() - interval 7 day",
                        Long.class, eventType, projectId);
                return count == null ? 0 : count;
            }
            Long count = jdbcTemplate.queryForObject(
                    "select count(*) from ai_audit_logs where event_type = ? "
                            + "and created_at > now() - interval 7 day", Long.class, eventType);
            return count == null ? 0 : count;
        } catch (Exception e) {
            return 0;
        }
    }

    /** detail_json 含指定原因串的缺失事件计数（identityUnresolved 归因口径）。 */
    private long eventDetailLikeCount(Long projectId, String reasonToken) {
        try {
            if (jdbcTemplate == null) {
                return 0;
            }
            String like = "%" + reasonToken + "%";
            if (projectId != null) {
                Long count = jdbcTemplate.queryForObject(
                        "select count(*) from ai_audit_logs where event_type = 'CHAIN_ENUM_MISSING_SAST' "
                                + "and detail_json like ? and project_id = ? "
                                + "and created_at > now() - interval 7 day",
                        Long.class, like, projectId);
                return count == null ? 0 : count;
            }
            Long count = jdbcTemplate.queryForObject(
                    "select count(*) from ai_audit_logs where event_type = 'CHAIN_ENUM_MISSING_SAST' "
                            + "and detail_json like ? and created_at > now() - interval 7 day",
                    Long.class, like);
            return count == null ? 0 : count;
        } catch (Exception e) {
            return 0;
        }
    }

    private static Map<String, Long> emptyLongBlock() {
        Map<String, Long> empty = new LinkedHashMap<String, Long>();
        empty.put("attempted", Long.valueOf(0));
        empty.put("snapshotChains", Long.valueOf(0));
        empty.put("envelopeChains", Long.valueOf(0));
        empty.put("phpMapperChains", Long.valueOf(0));
        empty.put("skippedNoInput", Long.valueOf(0));
        empty.put("skippedUnknownFormat", Long.valueOf(0));
        empty.put("failures", Long.valueOf(0));
        return empty;
    }
}
