package com.codeaudit.code_audit_backend.analysis.framework;

import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import org.neo4j.driver.Values;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import com.codeaudit.code_audit_backend.scan.Neo4jCancellationGuard;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;

import java.util.HashMap;
import java.util.Map;

@Service
public class FrameworkModelGraphWriter {

    private static final Logger log = LoggerFactory.getLogger(FrameworkModelGraphWriter.class);

    /** 单条模型签名最多合成 20 条入口边；常见方法名（如 execute）命中超限时其余方法拿不到合成边。 */
    static final int SYNTHETIC_EDGE_MATCH_LIMIT = 20;

    private final JavaFrameworkModelPackService packService;
    private final Driver driver;

    @Autowired
    public FrameworkModelGraphWriter(JavaFrameworkModelPackService packService,
                                     @Autowired(required = false) Driver driver) {
        this.packService = packService;
        this.driver = driver;
    }

    public int persist(Long projectId) {
        if (projectId == null || packService == null || !packService.enabledAndHealthy() || driver == null) {
            return 0;
        }
        FrameworkModelPack pack = packService.getPack();
        int written = 0;
        try (Session session = driver.session()) {
            for (FrameworkModelEntry entry : pack.getEntries()) {
                Neo4jCancellationGuard.throwIfCancelled();
                if (entry == null || !StringUtils.hasText(entry.getSignature())) {
                    continue;
                }
                String kind = entry.getKind() == null ? "" : entry.getKind();
                if (!"sink".equalsIgnoreCase(kind) && !"source".equalsIgnoreCase(kind)) {
                    continue;
                }
                Map<String, Object> params = edgeParams(projectId, pack, entry);
                int entryWritten = session.writeTransaction(tx -> tx.run(
                        "MATCH (callee:Method) "
                                + "WHERE callee.projectId = $projectId "
                                + "AND (coalesce(callee.logicalId,'') CONTAINS $needle "
                                + "OR coalesce(callee.id,'') CONTAINS $needle) "
                                + "WITH callee LIMIT " + SYNTHETIC_EDGE_MATCH_LIMIT + " "
                                + "MERGE (caller:Method {projectId: $projectId, logicalId: $callerId}) "
                                + "ON CREATE SET caller.id = $callerId, caller.synthetic = true "
                                + "MERGE (caller)-[r:CALLS]->(callee) "
                                + "SET r.synthetic = true, r.modelId = $modelId, r.modelVersion = $modelVersion, "
                                + "r.confidence = $confidence, r.reason = $reason, r.relSource = 'SYNTHETIC' "
                                + "RETURN count(r) AS n",
                        Values.value(params)
                ).single().get("n").asInt(0));
                written += entryWritten;
                declareMatchCapBlindSpotIfNeeded(session, projectId, params, entryWritten);
            }
        } catch (ScanCancelledException cancelled) {
            throw cancelled;
        } catch (Exception e) {
            log.warn("写入框架模型合成 CALLS 失败 projectId={} reason={}", projectId, e.getMessage());
            return written;
        }
        if (written > 0) {
            log.info("框架模型合成 CALLS 已写入 projectId={} count={}", projectId, written);
        }
        return written;
    }

    static Map<String, Object> edgeParams(Long projectId, FrameworkModelPack pack, FrameworkModelEntry entry) {
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("projectId", projectId);
        params.put("needle", signatureNeedle(entry.getSignature()));
        params.put("callerId", "framework:" + pack.getModelId() + ":" + entry.getId());
        params.put("modelId", pack.getModelId());
        params.put("modelVersion", pack.getVersion());
        params.put("confidence", Double.valueOf(0.7d));
        params.put("reason", "framework-model:" + entry.getId());
        return params;
    }

    static String signatureNeedle(String signature) {
        if (signature == null) {
            return "";
        }
        String trimmed = signature.trim();
        int paren = trimmed.indexOf('(');
        String typeAndMethod = paren > 0 ? trimmed.substring(0, paren) : trimmed;
        int dot = typeAndMethod.lastIndexOf('.');
        return dot >= 0 ? typeAndMethod.substring(dot + 1) : typeAndMethod;
    }

    /**
     * 盲区声明（TODO-143 追加，沿用 P1-② 模式）：命中数达到上限时追加一次只读计数，
     * 超限即声明——第 21+ 个匹配方法（常见方法名如 execute 的同名碰撞）拿不到合成入口边，
     * 对应入口链路在图上不可达（漏报边界）。只在恰好触顶时多一次轻量查询。
     */
    private void declareMatchCapBlindSpotIfNeeded(Session session, Long projectId,
            Map<String, Object> params, int entryWritten) {
        if (entryWritten < SYNTHETIC_EDGE_MATCH_LIMIT) {
            return;
        }
        try {
            long matched = session.readTransaction(tx -> tx.run(
                    "MATCH (callee:Method) "
                            + "WHERE callee.projectId = $projectId "
                            + "AND (coalesce(callee.logicalId,'') CONTAINS $needle "
                            + "OR coalesce(callee.id,'') CONTAINS $needle) "
                            + "RETURN count(callee) AS matched",
                    Values.value(params)
            ).single().get("matched").asLong(0));
            if (matched > SYNTHETIC_EDGE_MATCH_LIMIT) {
                log.warn("[BLIND_SPOT] projectId={} 框架模型合成边 needle={} 命中 {} 个方法超过单点上限 {}："
                                + "第 {}+ 个方法拿不到合成入口边，对应入口链路不可达",
                        projectId, params.get("needle"), matched, SYNTHETIC_EDGE_MATCH_LIMIT,
                        SYNTHETIC_EDGE_MATCH_LIMIT + 1);
            }
        } catch (Exception e) {
            log.debug("框架模型合成边截断检测失败（不影响写入）: {}", e.getMessage());
        }
    }
}
