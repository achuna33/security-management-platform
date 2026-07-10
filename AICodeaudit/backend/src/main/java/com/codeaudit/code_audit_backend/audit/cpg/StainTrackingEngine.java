package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintArtifactSession;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingProperties;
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
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;


/**
 *  (Stain Tracking Engine) 污点追踪引擎
 *  负责追踪污点传递路径是否进入Slink
 */

@Component
@RequiredArgsConstructor
@Slf4j
public class StainTrackingEngine {
    private final ProjectConfigService projectConfigService;
    private final CPGFlowService cpgFlowService;
    private final TaintTrackingProperties taintTrackingProperties;
    private final ClassDecompileCacheService classDecompileCacheService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships) throws IOException {
        log.info("污点追踪方案 1 开始，projectId={} parallelism={}",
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
            log.info("污点追踪全部完成，共收集命中结果 {} 条", result.size());
            return result;
        } catch (java.util.zip.ZipException ze) {
            log.error("文件 {} 无法作为压缩包打开，跳过：{}", filename, ze.getMessage());
            return empty;
        } catch (Exception e) {
            if (e instanceof IOException) {
                throw (IOException) e;
            }
            throw new IOException("污点追踪失败: " + e.getMessage(), e);
        }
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
        Set<Integer> currentTaintedParamIndices = null;
        Iterator<String> iterator = work.stainClassTrack.iterator();
        if (!iterator.hasNext()) {
            return;
        }
        String entryName = iterator.next();
        while (iterator.hasNext()) {
            String sign = entryName;
            int lastDotIdx = entryName.lastIndexOf('.');
            if (lastDotIdx <= 0) {
                log.error("entryName 格式异常，entryName={}，跳过本跳", entryName);
                break;
            }

            TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
            if (classSource == null) {
                taintHitMap.put(work.vulnKey, false);
                return;
            }

            String nextEntryName = iterator.next();
            CPGGraph hopResult = cpgFlowService.buildAndSaveFlowGraphFull(
                    classSource.parseResult,
                    Long.valueOf(work.projectId),
                    classSource.fullCode,
                    sign,
                    nextEntryName,
                    currentTaintedParamIndices);
            boolean isContinue = Boolean.TRUE.equals(hopResult.getIsContinue());

            if (isContinue) {
                List<Integer> argIndices = hopResult.getTaintedArgIndices();
                if (argIndices != null && !argIndices.isEmpty()) {
                    currentTaintedParamIndices = new HashSet<Integer>(argIndices);
                } else {
                    currentTaintedParamIndices = null;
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
