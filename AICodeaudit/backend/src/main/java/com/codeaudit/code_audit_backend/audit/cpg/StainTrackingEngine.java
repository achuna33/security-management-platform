package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintArtifactSession;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintEvidenceVerdictPolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkArgumentPolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SingleMethodTaintAnalyzer;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkSpec;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingProperties;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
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
    private final ScanStageExecutorService scanStageExecutorService;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships) throws IOException {
        return parseDetailed(projectId, relationships).getLegacyVerdicts();
    }

    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships) throws IOException {
        log.info("污点追踪方案 1 开始，projectId={} parallelism={}",
                projectId, taintTrackingProperties.resolvedParallelism());

        ProjectConfigDTO projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.valueOf(projectId));
        if (projectConfigDTO == null) {
            log.error("projectConfigDTO 为空，projectId={}，跳过污点追踪", projectId);
            return TaintTrackingReport.degraded("项目配置缺失，无法执行污点追踪");
        }
        String filename = projectConfigDTO.getFileUuid();
        if (filename == null || filename.isEmpty()) {
            log.error("fileUuid 为空，projectId={}，跳过污点追踪", projectId);
            return TaintTrackingReport.degraded("上传制品缺失，无法执行污点追踪");
        }

        final List<ChainWork> works = collectChainWorks(projectId, relationships);
        try (TaintArtifactSession artifactSession = TaintArtifactSession.open(
                uploadFilePath, filename, classDecompileCacheService)) {
            List<TaintChainParallelExecutor.DetailedChainTracker> tasks =
                    new ArrayList<TaintChainParallelExecutor.DetailedChainTracker>();
            for (final ChainWork work : works) {
                tasks.add(new TaintChainParallelExecutor.DetailedChainTracker() {
                    @Override
                    public void track(TaintArtifactSession session,
                                      Map<String, Boolean> legacyVerdicts,
                                      Map<String, FindingVerdict> verdicts,
                                      Map<String, String> reasons) throws Exception {
                        trackSingleResult(work, session, legacyVerdicts, verdicts, reasons);
                    }
                });
            }
            TaintTrackingReport result = TaintChainParallelExecutor.runDetailed(
                    tasks, artifactSession, taintTrackingProperties.resolvedParallelism(), scanStageExecutorService);
            log.info("污点追踪全部完成，共收集结果 {} 条", result.getLegacyVerdicts().size());
            return result;
        } catch (java.util.zip.ZipException ze) {
            log.error("文件 {} 无法作为压缩包打开，跳过：{}", filename, ze.getMessage());
            return TaintTrackingReport.degraded("上传制品无法打开: " + safeMessage(ze));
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
            if (!(classInfoObj instanceof Map)) {
                continue;
            }
            Map<String, Object> classInfo = (Map<String, Object>) classInfoObj;
            Object propsObj = classInfo.get("properties");
            if (!(propsObj instanceof Map)) {
                continue;
            }
            Map<String, Object> props = (Map<String, Object>) propsObj;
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
        if (stainClassTrack.isEmpty()) {
            log.warn("relationship 未包含可解析的方法节点，跳过本条结果，ruleId={}", ruleId);
            return null;
        }
        String firstVar = relationshipParts.length > 0 ? relationshipParts[0] : "x";
        Map<String, Object> rootNodeMap = result.get(firstVar) instanceof Map
                ? (Map<String, Object>) result.get(firstVar) : null;
        Map<String, Object> properties = rootNodeMap != null && rootNodeMap.get("properties") instanceof Map
                ? (Map<String, Object>) rootNodeMap.get("properties") : null;
        String className = propertyText(properties, "className");
        String methodName = propertyText(properties, "name");
        String line = propertyText(properties, "line");
        String vulnKey = className + ":" + methodName + ":" + line;
        String sinkPattern = result.get("sinkPattern") != null
                ? String.valueOf(result.get("sinkPattern")) : "";
        String sanitizerPattern = result.get("sanitizerPattern") != null
                ? String.valueOf(result.get("sanitizerPattern")) : "";
        TaintSinkSpec sinkSpec = new TaintSinkSpec(ruleId, sinkPattern, sanitizerPattern,
                stainClassTrack.get(stainClassTrack.size() - 1));
        return new ChainWork(projectId, ruleId, stainClassTrack, vulnKey, sinkSpec, result);
    }

    private void trackSingleResult(ChainWork work,
                                   TaintArtifactSession artifactSession,
                                   Map<String, Boolean> legacyVerdicts,
                                   Map<String, FindingVerdict> verdicts,
                                   Map<String, String> reasons) throws IOException {
        Set<Integer> currentTaintedParamIndices = null;
        boolean assumedSource = false;
        boolean incompleteBinding = false;
        Iterator<String> iterator = work.stainClassTrack.iterator();
        if (!iterator.hasNext()) {
            return;
        }
        String entryName = iterator.next();
        if (work.stainClassTrack.size() == 1) {
            TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(entryName);
            if (classSource == null) {
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                        FindingVerdict.INCONCLUSIVE,
                        "缺少单方法 Sink 所需的类源码或字节码: " + entryName);
                return;
            }
            SingleMethodTaintAnalyzer.Result local = SingleMethodTaintAnalyzer.analyze(
                    classSource.parseResult, classSource.fullCode, entryName,
                    work.sinkSpec.forCandidate(entryName));
            work.resultRow.put("localTaintVerdict", local.getVerdict().name());
            work.resultRow.put("localTaintReason", local.getReason());
            if (local.getSinkLine() != null) {
                work.resultRow.put("localSinkLine", local.getSinkLine());
            }
            TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                    local.getVerdict(), local.getVerdict() == FindingVerdict.PROVEN ? null : local.getReason());
            return;
        }
        while (iterator.hasNext()) {
            String sign = entryName;
            int lastDotIdx = entryName.lastIndexOf('.');
            if (lastDotIdx <= 0) {
                log.error("entryName 格式异常，entryName={}，跳过本跳", entryName);
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                        FindingVerdict.INCONCLUSIVE, "调用链节点标识格式异常: " + entryName);
                break;
            }

            TaintArtifactSession.ClassSource classSource = artifactSession.loadForMethodEntry(sign);
            if (classSource == null) {
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                        FindingVerdict.INCONCLUSIVE, "缺少污点追踪所需的类源码或字节码: " + sign);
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
            assumedSource |= hopResult.isAssumedTaintSource();
            incompleteBinding |= hopResult.isIncompleteTaintBinding();

            if (isContinue) {
                List<Integer> argIndices = hopResult.getTaintedArgIndices();
                if (argIndices != null && !argIndices.isEmpty()) {
                    currentTaintedParamIndices = new HashSet<Integer>(argIndices);
                } else {
                    currentTaintedParamIndices = null;
                }
                entryName = nextEntryName;
                if (!iterator.hasNext()) {
                    boolean hit = TaintSinkArgumentPolicy.isConfirmedHit(
                            nextEntryName, hopResult.getTaintedArgIndices());
                    TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                            TaintEvidenceVerdictPolicy.resolveFinal(hit, assumedSource, incompleteBinding),
                            TaintEvidenceVerdictPolicy.degradationReason(
                                    hit, assumedSource, incompleteBinding));
                }
            } else {
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons, work.ruleId, work.vulnKey,
                        TaintEvidenceVerdictPolicy.resolveFinal(false, assumedSource, incompleteBinding),
                        assumedSource || incompleteBinding
                                ? TaintEvidenceVerdictPolicy.degradationReason(
                                        false, assumedSource, incompleteBinding)
                                : "当前调用链跳转未确认污染数据流入下一跳");
                return;
            }
        }
    }

    private static String safeMessage(Throwable error) {
        return error != null && error.getMessage() != null && !error.getMessage().trim().isEmpty()
                ? error.getMessage() : error.getClass().getSimpleName();
    }

    private static String propertyText(Map<String, Object> properties, String key) {
        Object value = properties != null ? properties.get(key) : null;
        return value != null ? String.valueOf(value) : "";
    }

    private static final class ChainWork {
        private final int projectId;
        private final Long ruleId;
        private final List<String> stainClassTrack;
        private final String vulnKey;
        private final TaintSinkSpec sinkSpec;
        private final Map<String, Object> resultRow;

        private ChainWork(int projectId, Long ruleId, List<String> stainClassTrack, String vulnKey,
                          TaintSinkSpec sinkSpec, Map<String, Object> resultRow) {
            this.projectId = projectId;
            this.ruleId = ruleId;
            this.stainClassTrack = stainClassTrack;
            this.vulnKey = vulnKey;
            this.sinkSpec = sinkSpec;
            this.resultRow = resultRow;
        }
    }
}
