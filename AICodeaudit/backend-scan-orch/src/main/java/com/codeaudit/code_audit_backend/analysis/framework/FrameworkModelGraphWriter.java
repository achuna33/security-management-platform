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
                written += session.writeTransaction(tx -> tx.run(
                        "MATCH (callee:Method) "
                                + "WHERE callee.projectId = $projectId "
                                + "AND (coalesce(callee.logicalId,'') CONTAINS $needle "
                                + "OR coalesce(callee.id,'') CONTAINS $needle) "
                                + "WITH callee LIMIT 20 "
                                + "MERGE (caller:Method {projectId: $projectId, logicalId: $callerId}) "
                                + "ON CREATE SET caller.id = $callerId, caller.synthetic = true "
                                + "MERGE (caller)-[r:CALLS]->(callee) "
                                + "SET r.synthetic = true, r.modelId = $modelId, r.modelVersion = $modelVersion, "
                                + "r.confidence = $confidence, r.reason = $reason, r.relSource = 'SYNTHETIC' "
                                + "RETURN count(r) AS n",
                        Values.value(params)
                ).single().get("n").asInt(0));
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
}
