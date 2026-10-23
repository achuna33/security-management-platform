package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.repository.AuditChainRepository;
import com.codeaudit.code_audit_backend.repository.AuditChainVerdictRepository;
import com.codeaudit.code_audit_backend.service.BlackboardGraphAssembler;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;

/**
 * TODO-095 黑板可视化（零门槛入口）——只读聚合端点。
 * <p>
 * 摘要口径：∪ 图是世界模型（跨项目），按全局统计——边来源分布（SAST_SEEDED/LEGACY/
 * LLM_PROPOSED/未标）、入口数、链级判定分布。Cypher 全部为本类常量，天然过
 * {@code CypherQueryValidator.assertReadOnly} 只读护栏；图服务缺席时图侧字段归零、
 * 判定计数仍返回（摘要行部分降级而非整体失败）。
 * <p>
 * 项目总览（graph）：以黑板为中心看全部漏洞——项目所有链叠加为一张 DAG，
 * 节点去重后按角色标注（入口/sink=漏洞位），附 verdict 与严重度。聚合本体见
 * {@link BlackboardGraphAssembler}（TODO-152 拆出）。
 * <p>
 * TODO-152 P0 graph 响应缓存：聚合冷路径在大项目上是秒级（项目 72 实测 13~26s，见
 * Assembler 类注释），本层缓存序列化结果——签名探针（项目链 count/max(id) + 全局最新
 * 判定 id，三条索引点查）未变则直接回缓存字节；同 key 在途请求共享一次计算（dev 下
 * StrictMode 双发、多标签页并发不再重复扫库）。已知不覆盖：漏洞 name/severity 的行内
 * 编辑（无 updated_at 列可探，变更频率低，接受到下一链/判定变更后自然失效）。
 */
@Slf4j
@RestController
@RequestMapping("/api/blackboard")
@RequiredArgsConstructor
public class BlackboardViewController {

    private static final String EDGE_ORIGIN_DIST =
            "MATCH ()-[r:CALLS]->() RETURN r.origin AS origin, r.engine AS engine, count(r) AS edges ORDER BY edges DESC";
    private static final String ENTRY_COUNT =
            "MATCH (e:EntryPoint) RETURN count(e) AS total";
    private static final String METHOD_COUNT =
            "MATCH (m:Method) RETURN count(m) AS total";

    private final Neo4jService neo4jService;
    private final AuditChainVerdictRepository verdictRepository;
    /** PR-6 观测面：链证据指标（多语言链证据方案 §8.2 口径的持久层聚合）。 */
    private final com.codeaudit.code_audit_backend.analysis.chain.ChainEvidenceStatsService chainEvidenceStatsService;
    private final AuditChainRepository chainRepository;
    private final BlackboardGraphAssembler graphAssembler;
    private final ObjectMapper objectMapper;

    /** 图缓存条目上限（条目≈序列化后的图 JSON，大项目约 5MB；LRU 淘汰最久未访问项目）。 */
    private static final int GRAPH_CACHE_MAX_ENTRIES = 8;

    private static final class GraphCacheKey {
        final Long projectId;
        final int limit;

        GraphCacheKey(Long projectId, int limit) {
            this.projectId = projectId;
            this.limit = limit;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof GraphCacheKey)) {
                return false;
            }
            GraphCacheKey that = (GraphCacheKey) o;
            return limit == that.limit && projectId.equals(that.projectId);
        }

        @Override
        public int hashCode() {
            int result = projectId.hashCode();
            return 31 * result + limit;
        }
    }

    /** 缓存签名：项目链 (count, maxId) + 全局最新判定 id——探针失败时取 -1 恒不命中（直接回源）。 */
    private static final class GraphSignature {
        final long chainCount;
        final long chainMaxId;
        final long verdictMaxId;

        GraphSignature(long chainCount, long chainMaxId, long verdictMaxId) {
            this.chainCount = chainCount;
            this.chainMaxId = chainMaxId;
            this.verdictMaxId = verdictMaxId;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof GraphSignature)) {
                return false;
            }
            GraphSignature that = (GraphSignature) o;
            return chainCount == that.chainCount && chainMaxId == that.chainMaxId
                    && verdictMaxId == that.verdictMaxId;
        }

        @Override
        public int hashCode() {
            int result = (int) (chainCount ^ (chainCount >>> 32));
            result = 31 * result + (int) (chainMaxId ^ (chainMaxId >>> 32));
            return 31 * result + (int) (verdictMaxId ^ (verdictMaxId >>> 32));
        }
    }

    private static final class CachedGraph {
        final GraphSignature signature;
        final byte[] json;

        CachedGraph(GraphSignature signature, byte[] json) {
            this.signature = signature;
            this.json = json;
        }
    }

    private final Map<GraphCacheKey, CachedGraph> graphCache = Collections.synchronizedMap(
            new LinkedHashMap<GraphCacheKey, CachedGraph>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<GraphCacheKey, CachedGraph> eldest) {
                    return size() > GRAPH_CACHE_MAX_ENTRIES;
                }
            });

    /** 同 key 在途聚合：并发请求共享一次计算（首个请求线程算，其余等同一 future）。 */
    private final ConcurrentHashMap<GraphCacheKey, CompletableFuture<byte[]>> inFlightGraphs =
            new ConcurrentHashMap<GraphCacheKey, CompletableFuture<byte[]>>();

    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> summary() {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        Map<String, Long> byOrigin = new LinkedHashMap<String, Long>();
        long totalEdges = 0;
        long methods = 0;
        long entryPoints = 0;
        try {
            List<Map<String, Object>> rows = neo4jService.executeQuery(EDGE_ORIGIN_DIST);
            if (rows != null) {
                for (Map<String, Object> row : rows) {
                    String origin = row.get("origin") == null ? "UNMARKED" : String.valueOf(row.get("origin"));
                    String engine = row.get("engine") == null ? null : String.valueOf(row.get("engine"));
                    // 迁移存量边 origin 同为 SAST_SEEDED（engine=LEGACY）——按 engine 拆出，
                    // 让「引擎新落的边」与「迁移存量」在摘要里可区分
                    String key = "SAST_SEEDED".equals(origin) && "LEGACY".equals(engine) ? "LEGACY" : origin;
                    long edges = row.get("edges") instanceof Number ? ((Number) row.get("edges")).longValue() : 0;
                    byOrigin.merge(key, Long.valueOf(edges), Long::sum);
                    totalEdges += edges;
                }
            }
            methods = scalarCount(neo4jService.executeQuery(METHOD_COUNT));
            entryPoints = scalarCount(neo4jService.executeQuery(ENTRY_COUNT));
        } catch (Exception e) {
            log.warn("黑板摘要图侧统计失败（降级为零值）: {}", e.getMessage());
        }
        Map<String, Long> verdicts = new LinkedHashMap<String, Long>();
        try {
            for (AuditChainVerdictRepository.VerdictCount row : verdictRepository.countByVerdict()) {
                verdicts.put(row.getVerdict() == null ? "UNKNOWN" : row.getVerdict(),
                        row.getTotal() == null ? 0L : row.getTotal());
            }
        } catch (Exception e) {
            log.warn("黑板摘要判定统计失败（降级为零值）: {}", e.getMessage());
        }
        body.put("methods", Long.valueOf(methods));
        body.put("edges", Long.valueOf(totalEdges));
        body.put("byOrigin", byOrigin);
        body.put("entryPoints", Long.valueOf(entryPoints));
        body.put("verdicts", verdicts);
        // PR-6 观测面：链证据指标块（SQL 聚合，失败降级为零值——不阻塞黑板摘要）
        try {
            body.put("chainEvidence", chainEvidenceStatsService.globalStats());
        } catch (Exception e) {
            log.warn("黑板摘要链证据统计失败（降级为零值）: {}", e.getMessage());
        }
        return ResponseEntity.ok(body);
    }

    private static long scalarCount(List<Map<String, Object>> rows) {
        if (rows == null || rows.isEmpty()) {
            return 0;
        }
        Object value = rows.get(0).get("total");
        return value instanceof Number ? ((Number) value).longValue() : 0;
    }

    /**
     * TODO-095/TODO-152 项目黑板总览：缓存 + 在途合并 + 聚合器。
     * 签名命中回缓存字节（毫秒级）；未命中由首个请求线程聚合（只读事务收口在 Assembler），
     * 并发同 key 请求等同一结果。响应体为预序列化 JSON 字节（契约与旧 Map 序列化一致）。
     */
    @GetMapping("/project/{projectId}/graph")
    public ResponseEntity<byte[]> projectGraph(@PathVariable("projectId") Long projectId,
                                               @RequestParam(value = "limit", required = false, defaultValue = "400") int limit) {
        GraphCacheKey key = new GraphCacheKey(projectId, limit);
        GraphSignature signature = currentGraphSignature(projectId);
        CachedGraph hit = graphCache.get(key);
        if (hit != null && hit.signature.equals(signature)) {
            return jsonBody(hit.json);
        }
        return jsonBody(computeGraphShared(key, signature, projectId, limit));
    }

    private GraphSignature currentGraphSignature(Long projectId) {
        try {
            long chainCount = 0;
            long chainMaxId = 0;
            List<Object[]> rows = chainRepository.countAndMaxIdByProjectId(projectId);
            if (rows != null && !rows.isEmpty() && rows.get(0) != null) {
                Object[] cells = rows.get(0);
                chainCount = asLong(cells[0]);
                chainMaxId = asLong(cells[1]);
            }
            Long verdictMax = verdictRepository.maxVerdictId();
            return new GraphSignature(chainCount, chainMaxId, verdictMax == null ? 0L : verdictMax.longValue());
        } catch (Exception e) {
            log.warn("黑板图缓存签名探针失败（跳过缓存直接聚合）: {}", e.getMessage());
            return new GraphSignature(-1L, -1L, -1L);
        }
    }

    private static long asLong(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : 0L;
    }

    /**
     * 在途合并：computeIfAbsent 只登记空 future（锁内不做长计算），登记成功的线程成为
     * owner 同步聚合并 complete；其余线程（dev StrictMode 双发/并发标签页）等同一 future。
     * owner 无论成败都在 finally 摘除在途项，失败时不落缓存、下次请求重算。
     */
    private byte[] computeGraphShared(GraphCacheKey key, GraphSignature signature,
                                      Long projectId, int limit) {
        boolean[] owner = { false };
        CompletableFuture<byte[]> future = inFlightGraphs.computeIfAbsent(key, k -> {
            owner[0] = true;
            return new CompletableFuture<byte[]>();
        });
        if (owner[0]) {
            try {
                byte[] json = objectMapper.writeValueAsBytes(graphAssembler.assemble(projectId, limit));
                graphCache.put(key, new CachedGraph(signature, json));
                future.complete(json);
            } catch (Throwable t) {
                future.completeExceptionally(t);
                if (t instanceof RuntimeException) {
                    throw (RuntimeException) t;
                }
                if (t instanceof Error) {
                    throw (Error) t;
                }
                throw new IllegalStateException("黑板图聚合失败", t);
            } finally {
                inFlightGraphs.remove(key, future);
            }
        }
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("黑板图聚合等待被中断", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IllegalStateException("黑板图聚合失败", cause);
        }
    }

    private static ResponseEntity<byte[]> jsonBody(byte[] json) {
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(json);
    }
}
