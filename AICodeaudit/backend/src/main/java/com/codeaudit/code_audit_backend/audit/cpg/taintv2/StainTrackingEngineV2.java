package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.CPGGraph;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintArtifactSession;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 污点追踪方案 2：与 {@link com.codeaudit.code_audit_backend.audit.cpg.StainTrackingEngine} 并行，
 * 通过 {@link TaintTrackingCoordinator} 按配置切换，默认启用（{@code audit.taint-tracking.version=v2}）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class StainTrackingEngineV2 {

    private final ProjectConfigService projectConfigService;
    private final CPGFlowService cpgFlowService;
    private final TaintTrackingProperties taintTrackingProperties;
    private final ClassDecompileCacheService classDecompileCacheService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        log.info("污点追踪方案 2 开始，projectId={} parallelism={}",
                projectId, taintTrackingProperties.resolvedParallelism());
        Map<String, Boolean> empty = new HashMap<String, Boolean>();

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.valueOf(projectId));
        if (projectConfigDTO == null) {
            log.error("projectConfigDTO 为空，projectId={}，跳过污点追踪", projectId);
            return empty;
        }
        String filename = projectConfigDTO.getFileUuid();
        if (filename == null || filename.isEmpty()) {
            log.error("fileUuid 为空，projectId={}，跳过污点追踪", projectId);
            return empty;
        }

        final List<ChainWork> works = collectChainWorks(projectId, relationships);
        try (TaintArtifactSession artifactSession = TaintArtifactSession.open(
                uploadFilePath, filename, classDecompileCacheService)) {
            List<TaintChainParallelExecutor.ChainTracker> tasks = new ArrayList<TaintChainParallelExecutor.ChainTracker>();
            for (final ChainWork work : works) {
                tasks.add(new TaintChainParallelExecutor.ChainTracker() {
                    @Override
                    public void track(TaintArtifactSession session, Map<String, Boolean> taintHitMap) throws Exception {
                        trackSingleResult(work, session, taintHitMap);
                    }
                });
            }
            Map<String, Boolean> result = TaintChainParallelExecutor.runParallel(
                    tasks, artifactSession, taintTrackingProperties.resolvedParallelism());
            log.info("方案2 污点追踪完成，共 {} 条结果", result.size());
            return result;
        } catch (java.util.zip.ZipException ze) {
            log.error("无法打开压缩包 {}：{}", filename, ze.getMessage());
            return empty;
        } catch (Exception e) {
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            throw new IOException("方案2 污点追踪失败: " + e.getMessage(), e);
        }
    }

    public Map<String, Object> diagnoseChain(int projectId, List<String> stainClassTrack) throws IOException {
        Map<String, Object> diagnostics = new HashMap<String, Object>();
        diagnostics.put("version", "V2");
        if (stainClassTrack == null || stainClassTrack.size() <= 1) {
            diagnostics.put("status", "CHAIN_TOO_SHORT");
            diagnostics.put("message", "污点逐跳诊断需要至少两个调用链节点。");
            return diagnostics;
        }

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.valueOf(projectId));
        if (projectConfigDTO == null || projectConfigDTO.getFileUuid() == null
                || projectConfigDTO.getFileUuid().isEmpty()) {
            diagnostics.put("status", "PROJECT_ARTIFACT_MISSING");
            diagnostics.put("message", "项目配置或上传制品缺失，无法执行污点逐跳诊断。");
            return diagnostics;
        }

        List<Map<String, Object>> hops = new ArrayList<Map<String, Object>>();
        diagnostics.put("chain", new ArrayList<String>(stainClassTrack));
        try (TaintArtifactSession artifactSession =
                     TaintArtifactSession.open(uploadFilePath, projectConfigDTO.getFileUuid(), classDecompileCacheService)) {
            CrossHopTaintState crossHopState = null;
            boolean nextHopV1Fallback = false;

            Iterator<String> iterator = stainClassTrack.iterator();
            String entryName = iterator.next();
            while (iterator.hasNext()) {
                String sign = entryName;
                String nextEntryName = iterator.next();
                Map<String, Object> hop = new HashMap<String, Object>();
                hop.put("from", sign);
                hop.put("to", nextEntryName);

                TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
                if (classSource == null) {
                    hop.put("status", "MISSING_CLASS_SOURCE");
                    hop.put("message", "找不到当前跳方法所属类源码/字节码。");
                    hops.add(hop);
                    diagnostics.put("status", "BROKEN");
                    diagnostics.put("brokenHopIndex", Integer.valueOf(hops.size() - 1));
                    diagnostics.put("hops", hops);
                    return diagnostics;
                }

                TaintHopOptions hopOptions;
                Set<Integer> incomingIndices;
                if (nextHopV1Fallback) {
                    hopOptions = null;
                    incomingIndices = null;
                    nextHopV1Fallback = false;
                    hop.put("fallback", "V1_ALL_PARAMS");
                } else if (crossHopState == null) {
                    hopOptions = TaintHopOptions.v2ChainEntry();
                    incomingIndices = null;
                } else {
                    hopOptions = TaintHopOptions.v2(crossHopState);
                    incomingIndices = crossHopState.getTaintedParamIndices();
                    hop.put("incomingTaintedParamIndices",
                            new ArrayList<Integer>(crossHopState.getTaintedParamIndices()));
                    hop.put("incomingTaintedArgVarNames",
                            new HashMap<Integer, String>(crossHopState.getTaintedArgVarNames()));
                }

                CPGGraph hopResult = cpgFlowService.buildAndSaveFlowGraphFull(
                        classSource.parseResult,
                        Long.valueOf(projectId),
                        classSource.fullCode,
                        sign,
                        nextEntryName,
                        incomingIndices,
                        hopOptions);

                hop.put("nodeCount", Integer.valueOf(hopResult.getNodeCount()));
                hop.put("edgeCount", Integer.valueOf(hopResult.getEdgeCount()));
                hop.put("isContinue", hopResult.getIsContinue());
                hop.put("taintedArgIndices", new ArrayList<Integer>(hopResult.getTaintedArgIndices()));
                hop.put("taintedArgVarNames",
                        new HashMap<Integer, String>(hopResult.getTaintedArgVarNames()));

                boolean isContinue = Boolean.TRUE.equals(hopResult.getIsContinue());
                if (!isContinue) {
                    hop.put("status", "TAINT_BREAK");
                    hop.put("message", "当前跳未确认污染数据流入下一跳调用。");
                    hops.add(hop);
                    diagnostics.put("status", "BROKEN");
                    diagnostics.put("brokenHopIndex", Integer.valueOf(hops.size() - 1));
                    diagnostics.put("hops", hops);
                    return diagnostics;
                }

                hop.put("status", "PASS");
                hops.add(hop);
                crossHopState = CrossHopTaintState.fromHopResult(
                        new LinkedHashSet<Integer>(hopResult.getTaintedArgIndices()),
                        hopResult.getTaintedArgVarNames());
                if (crossHopState.isEmpty()) {
                    crossHopState = null;
                    nextHopV1Fallback = true;
                    hop.put("nextHopFallback", "V1_ALL_PARAMS");
                }
                entryName = nextEntryName;
            }
        }

        diagnostics.put("status", "PASS");
        diagnostics.put("hops", hops);
        return diagnostics;
    }

    @SuppressWarnings("unchecked")
    private List<ChainWork> collectChainWorks(int projectId,
                                              Map<Long, List<Map<String, Object>>> relationships) {
        List<ChainWork> works = new ArrayList<ChainWork>();
        for (Map.Entry<Long, List<Map<String, Object>>> entry : relationships.entrySet()) {
            Long ruleId = entry.getKey();
            List<Map<String, Object>> results = entry.getValue();
            if (results == null) {
                continue;
            }
            for (Map<String, Object> result : results) {
                ChainWork work = buildChainWork(projectId, ruleId, result);
                if (work != null) {
                    works.add(work);
                }
            }
        }
        return works;
    }

    @SuppressWarnings("unchecked")
    private ChainWork buildChainWork(int projectId, Long ruleId, Map<String, Object> result) {
        Object relationshipObj = result.get("relationship");
        if (relationshipObj == null || !(relationshipObj instanceof String)) {
            log.warn("relationship 为空或类型不正确，跳过本条结果，ruleId={}", ruleId);
            return null;
        }
        String[] relationshipParts = ((String) relationshipObj).split("->");

        List<String> stainClassTrack = new ArrayList<String>();
        for (String v : relationshipParts) {
            Object classInfoObj = result.get(v);
            if (classInfoObj == null || !(classInfoObj instanceof HashMap)) {
                log.warn("关系路径节点 '{}' 在 result 中不存在或类型不正确，跳过", v);
                continue;
            }
            HashMap<String, Object> classInfo = (HashMap<String, Object>) classInfoObj;
            Object propsObj = classInfo.get("properties");
            if (propsObj == null || !(propsObj instanceof HashMap)) {
                continue;
            }
            HashMap<String, Object> props = (HashMap<String, Object>) propsObj;
            String classNameMethod = props.get("logicalId") != null
                    ? String.valueOf(props.get("logicalId")) : null;
            if (classNameMethod == null || classNameMethod.isEmpty()) {
                Object storedId = props.get("id");
                if (storedId != null) {
                    classNameMethod = MethodNeo4jIds.logicalIdFromStorageId(String.valueOf(storedId));
                }
            }
            if (classNameMethod == null || classNameMethod.isEmpty()) {
                continue;
            }
            stainClassTrack.add(classNameMethod);
        }
        if (stainClassTrack.size() <= 1) {
            return null;
        }

        String firstVar = relationshipParts.length > 0 ? relationshipParts[0] : "x";
        HashMap<String, Object> rootNodeMap = (HashMap<String, Object>) result.get(firstVar);
        HashMap<String, String> properties = rootNodeMap != null
                ? (HashMap<String, String>) rootNodeMap.get("properties") : null;
        String className = properties != null ? properties.get("className") : "";
        String methodName = properties != null ? properties.get("name") : "";
        String line = properties != null ? properties.get("line") : "";
        String vulnKey = className + ":" + methodName + ":" + line;

        return new ChainWork(projectId, stainClassTrack, vulnKey);
    }

    private void trackSingleResult(ChainWork work,
                                   TaintArtifactSession artifactSession,
                                   Map<String, Boolean> taintHitMap) throws IOException {
        CrossHopTaintState crossHopState = null;
        boolean nextHopV1Fallback = false;

        Iterator<String> iterator = work.stainClassTrack.iterator();
        if (!iterator.hasNext()) {
            return;
        }
        String entryName = iterator.next();
        while (iterator.hasNext()) {
            String sign = entryName;
            TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
            if (classSource == null) {
                log.error("找不到类文件 {}，中断链", sign);
                taintHitMap.put(work.vulnKey, false);
                return;
            }

            String nextEntryName = iterator.next();
            TaintHopOptions hopOptions;
            Set<Integer> incomingIndices;
            if (nextHopV1Fallback) {
                hopOptions = null;
                incomingIndices = null;
                nextHopV1Fallback = false;
            } else if (crossHopState == null) {
                hopOptions = TaintHopOptions.v2ChainEntry();
                incomingIndices = null;
            } else {
                hopOptions = TaintHopOptions.v2(crossHopState);
                incomingIndices = crossHopState.getTaintedParamIndices();
            }

            CodeParser.ParseResult parseResult = classSource.parseResult;
            String fullCode = classSource.fullCode;

            CPGGraph hopResult = cpgFlowService.buildAndSaveFlowGraphFull(
                    parseResult,
                    Long.valueOf(work.projectId),
                    fullCode,
                    sign,
                    nextEntryName,
                    incomingIndices,
                    hopOptions);

            boolean isContinue = Boolean.TRUE.equals(hopResult.getIsContinue());
            if (isContinue) {
                crossHopState = CrossHopTaintState.fromHopResult(
                        new LinkedHashSet<Integer>(hopResult.getTaintedArgIndices()),
                        hopResult.getTaintedArgVarNames());
                if (crossHopState.isEmpty()) {
                    crossHopState = null;
                    nextHopV1Fallback = true;
                }
                entryName = nextEntryName;
                if (!iterator.hasNext()) {
                    taintHitMap.put(work.vulnKey, true);
                }
            } else {
                taintHitMap.put(work.vulnKey, false);
                return;
            }
        }
    }

    private static final class ChainWork {
        private final int projectId;
        private final List<String> stainClassTrack;
        private final String vulnKey;

        private ChainWork(int projectId, List<String> stainClassTrack, String vulnKey) {
            this.projectId = projectId;
            this.stainClassTrack = stainClassTrack;
            this.vulnKey = vulnKey;
        }
    }
}
