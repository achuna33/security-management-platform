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

/**
 * 框架模型包 → 项目调用图的合成入口边：为"由框架调入"的入口方法补一个合成调用者节点
 * （{@code framework:<modelId>:<entryId>}，{@code synthetic = true}）。
 *
 * <p>写入面受两条约束（2026-11-27 靶场项目 239 漏报复盘）：</p>
 * <ol>
 *     <li>只对 {@code source} 条目写调用者节点。sink/propagator/sanitizer 是被调用方语义，
 *         此前 sink 也写调用者边，runtime-exec 于是"调用"了 Runtime.exec 自身；</li>
 *     <li>条目签名必须作为完整标识出现在被调方法的标识里（见 {@link #signaturePattern}）。
 *         此前取签名最后一段做 CONTAINS，jfinal-controller 的针是 Controller，
 *         Spring 的 ToolsController 被当成了 JFinal 入口。</li>
 * </ol>
 * <p>误挂的合成节点会立在真实入口上方：链查询"保留最深链"去重把真实入口链当成它的后缀丢掉，
 * 污点引擎又不认这种标识，整条候选按 NODE_ID_INVALID 中断。链查询侧已把合成节点排除在可见范围外
 * （{@code CallsPathQueryBuilder}），本类收紧的是写入面。</p>
 */
@Service
public class FrameworkModelGraphWriter {

    private static final Logger log = LoggerFactory.getLogger(FrameworkModelGraphWriter.class);

    /** 单条模型签名最多合成 20 条入口边；常见方法名（如 execute）命中超限时其余方法拿不到合成边。 */
    static final int SYNTHETIC_EDGE_MATCH_LIMIT = 20;

    /** 合成调用者要挂到哪些被调方法上：真实写入与触顶盲区计数共用，避免两处口径漂移。 */
    private static final String SYNTHETIC_CALLEE_MATCH =
            "MATCH (callee:Method) "
                    + "WHERE callee.projectId = $projectId "
                    + "AND coalesce(callee.logicalId, callee.id) =~ $signaturePattern ";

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
                if (!isSyntheticSourceEntry(entry)) {
                    continue;
                }
                Map<String, Object> params = edgeParams(projectId, pack, entry);
                if (params == null) {
                    continue;
                }
                int entryWritten = session.writeTransaction(tx -> tx.run(
                        SYNTHETIC_CALLEE_MATCH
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
                declareMatchCapBlindSpotIfNeeded(session, projectId, params, entry, entryWritten);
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

    /** 只有 source 条目表示"由框架调入的入口"，才配得上调用者节点。 */
    static boolean isSyntheticSourceEntry(FrameworkModelEntry entry) {
        return entry != null && "source".equalsIgnoreCase(entry.getKind());
    }

    /**
     * 条目签名 → 被调方法的匹配正则；签名不是限定名时返回 null（该条目不写合成边）。
     *
     * <p>图上的 Method 节点没有注解/继承事实，判不了"类 extends X / 方法 @X"，所以只认能从标识里
     * 直接读出的事实：条目签名（限定类型名或限定方法名）作为完整标识出现在方法标识里——前面不能是
     * 字母、数字、下划线、{@code $}、{@code .}，后面不能是字母、数字、下划线、{@code $}。
     * 召回因此很低（JFinal 的 action 方法签名里不会出现 Controller），但命中即可靠；在图能承载
     * 注解/继承事实之前，宁可少写也不误挂。</p>
     *
     * <p>Neo4j 的 {@code =~} 是整串全匹配且不支持环视，边界写成可选前后缀形态。</p>
     */
    static String signaturePattern(String signature) {
        if (signature == null) {
            return null;
        }
        String trimmed = signature.trim();
        int paren = trimmed.indexOf('(');
        String qualified = (paren > 0 ? trimmed.substring(0, paren) : trimmed).trim();
        if (qualified.indexOf('.') <= 0) {
            return null;
        }
        StringBuilder pattern = new StringBuilder("(?:.*[^A-Za-z0-9_$.])?");
        for (int i = 0; i < qualified.length(); i++) {
            char c = qualified.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_') {
                pattern.append(c);
            } else if (c == '.') {
                pattern.append("\\.");
            } else if (c == '$') {
                pattern.append("\\$");
            } else {
                // 泛型、数组、空白等：图上定位不可靠，整条放弃
                return null;
            }
        }
        pattern.append("(?:[^A-Za-z0-9_$].*)?");
        return pattern.toString();
    }

    /** 条目无法在图上可靠定位（签名不是限定名）时返回 null。 */
    static Map<String, Object> edgeParams(Long projectId, FrameworkModelPack pack, FrameworkModelEntry entry) {
        String signaturePattern = entry == null ? null : signaturePattern(entry.getSignature());
        if (signaturePattern == null) {
            return null;
        }
        Map<String, Object> params = new HashMap<String, Object>();
        params.put("projectId", projectId);
        params.put("signaturePattern", signaturePattern);
        params.put("callerId", "framework:" + pack.getModelId() + ":" + entry.getId());
        params.put("modelId", pack.getModelId());
        params.put("modelVersion", pack.getVersion());
        params.put("confidence", Double.valueOf(0.7d));
        params.put("reason", "framework-model:" + entry.getId());
        return params;
    }

    /**
     * 盲区声明（TODO-143 追加，沿用 P1-② 模式）：命中数达到上限时追加一次只读计数，
     * 超限即声明——第 21+ 个匹配方法（常见方法名如 execute 的同名碰撞）拿不到合成入口边，
     * 对应入口链路在图上不可达（漏报边界）。只在恰好触顶时多一次轻量查询。
     */
    private void declareMatchCapBlindSpotIfNeeded(Session session, Long projectId,
            Map<String, Object> params, FrameworkModelEntry entry, int entryWritten) {
        if (entryWritten < SYNTHETIC_EDGE_MATCH_LIMIT) {
            return;
        }
        try {
            long matched = session.readTransaction(tx -> tx.run(
                    SYNTHETIC_CALLEE_MATCH + "RETURN count(callee) AS matched",
                    Values.value(params)
            ).single().get("matched").asLong(0));
            if (matched > SYNTHETIC_EDGE_MATCH_LIMIT) {
                log.warn("[BLIND_SPOT] projectId={} 框架模型合成边 signature={} 命中 {} 个方法超过单点上限 {}："
                                + "第 {}+ 个方法拿不到合成入口边，对应入口链路不可达",
                        projectId, entry.getSignature(), matched, SYNTHETIC_EDGE_MATCH_LIMIT,
                        SYNTHETIC_EDGE_MATCH_LIMIT + 1);
            }
        } catch (Exception e) {
            log.debug("框架模型合成边截断检测失败（不影响写入）: {}", e.getMessage());
        }
    }
}
