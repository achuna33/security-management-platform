package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Loads and normalizes the latest persisted evidence for an AI audit. */
@Service
@RequiredArgsConstructor
@Slf4j
public class AuditEvidenceContextService {

    private static final int MAX_EVIDENCE_STEPS = 96;
    private static final int MAX_RELATED_METHODS = 128;
    private static final int MAX_STEP_TEXT_CHARS = 800;
    private static final int MAX_FORMATTED_EVIDENCE_CHARS = 32000;

    private final FindingEvidenceRepository findingEvidenceRepository;
    private final ObjectMapper objectMapper;

    public AuditEvidenceContext load(VulnerabilityDTO vulnerability) {
        String fallbackProofStatus = vulnerability != null ? vulnerability.getProofStatus() : null;
        if (vulnerability == null || vulnerability.getId() == null) {
            return AuditEvidenceContext.unavailable(fallbackProofStatus, "VULNERABILITY_ID_MISSING");
        }
        final Optional<FindingEvidence> latest;
        try {
            latest = findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(vulnerability.getId());
        } catch (Exception e) {
            log.warn("读取 AI 审计证据失败 vulnerabilityId={}: {}", vulnerability.getId(), e.getMessage());
            return AuditEvidenceContext.unavailable(fallbackProofStatus, "EVIDENCE_QUERY_FAILED");
        }
        if (!latest.isPresent()) {
            return AuditEvidenceContext.unavailable(fallbackProofStatus, "FINDING_EVIDENCE_MISSING");
        }
        return parse(latest.get(), fallbackProofStatus);
    }

    AuditEvidenceContext parse(FindingEvidence evidence, String fallbackProofStatus) {
        String proofStatus = firstText(evidence.getProofStatus(), fallbackProofStatus, "CANDIDATE");
        String degradationReason = trimToNull(evidence.getDegradationReason());
        String schemaVersion = null;
        boolean evidenceComplete = false;
        List<StepView> steps = new ArrayList<StepView>();
        Map<String, AuditEvidenceContext.MethodRef> methods =
                new LinkedHashMap<String, AuditEvidenceContext.MethodRef>();
        String parseFailure = null;
        boolean evidenceTruncated = false;
        String reachabilityProof = null;

        if (StringUtils.hasText(evidence.getEvidenceJson())) {
            try {
                JsonNode root = objectMapper.readTree(evidence.getEvidenceJson());
                schemaVersion = text(root, "schemaVersion");
                JsonNode finding = root != null ? root.path("finding") : null;
                if (!StringUtils.hasText(schemaVersion) && finding != null) {
                    schemaVersion = text(finding, "schemaVersion");
                }
                // TODO-194：私有方法可达性证明（四事实证明性 NOT_REACHABLE）——
                // 携带证明即视为证据完备（守门放行否定结论），并渲染进模型可见的证据文本
                reachabilityProof = renderReachabilityProof(finding);
                evidenceComplete = declaredComplete(root) || declaredComplete(finding)
                        || reachabilityProof != null;
                if (!evidenceComplete) {
                    degradationReason = appendReason(degradationReason,
                            firstText(coverageReason(root), coverageReason(finding),
                                    "EVIDENCE_COVERAGE_INCOMPLETE"));
                }
                JsonNode stepArray = firstArray(
                        finding != null ? finding.get("evidence") : null,
                        root != null ? root.get("evidenceSteps") : null,
                        root != null ? root.get("valueFlow") : null);
                evidenceTruncated |= collectSteps(stepArray, steps, methods);
                evidenceTruncated |= collectRelatedMethods(
                        root != null ? root.get("relatedMethods") : null, methods);
                evidenceTruncated |= collectRelatedMethods(
                        finding != null ? finding.get("relatedMethods") : null, methods);
            } catch (Exception e) {
                parseFailure = "EVIDENCE_JSON_INVALID";
                evidenceComplete = false;
                log.warn("解析 AI 审计证据失败 evidenceId={} vulnerabilityId={}: {}",
                        evidence.getId(), evidence.getVulnerabilityId(), e.getMessage());
            }
        } else {
            parseFailure = "EVIDENCE_JSON_MISSING";
        }

        if (parseFailure != null) {
            degradationReason = appendReason(degradationReason, parseFailure);
        }
        if (!StringUtils.hasText(schemaVersion)) {
            schemaVersion = "legacy/unknown";
            evidenceComplete = false;
            degradationReason = appendReason(degradationReason, "EVIDENCE_SCHEMA_UNVERSIONED");
        }
        if (steps.isEmpty()) {
            evidenceComplete = false;
            degradationReason = appendReason(degradationReason, "EVIDENCE_STEPS_MISSING");
        }
        if (evidenceTruncated) {
            evidenceComplete = false;
            degradationReason = appendReason(degradationReason, "EVIDENCE_COLLECTION_TRUNCATED");
        }
        if (StringUtils.hasText(degradationReason)) {
            evidenceComplete = false;
        }

        String formatted = formatEvidence(evidence, schemaVersion, proofStatus, evidenceComplete,
                degradationReason, reachabilityProof, steps);
        if (formatted.length() > MAX_FORMATTED_EVIDENCE_CHARS) {
            evidenceComplete = false;
            degradationReason = appendReason(degradationReason, "EVIDENCE_TEXT_TRUNCATED");
            formatted = formatEvidence(evidence, schemaVersion, proofStatus, false,
                    degradationReason, reachabilityProof, steps);
            if (formatted.length() > MAX_FORMATTED_EVIDENCE_CHARS) {
                formatted = formatted.substring(0, MAX_FORMATTED_EVIDENCE_CHARS)
                        + "\n...(evidence truncated)";
            }
        }
        return AuditEvidenceContext.builder()
                .evidenceId(evidence.getId())
                .analysisRunId(evidence.getAnalysisRunId())
                .schemaVersion(schemaVersion)
                .engine(trimToNull(evidence.getEngine()))
                .engineVersion(trimToNull(evidence.getEngineVersion()))
                .proofStatus(proofStatus)
                .degradationReason(degradationReason)
                .available(true)
                .evidenceComplete(evidenceComplete)
                .formattedEvidence(formatted)
                .relatedMethods(new ArrayList<AuditEvidenceContext.MethodRef>(methods.values()))
                .build();
    }

    private boolean collectSteps(JsonNode array,
                                 List<StepView> steps,
                                 Map<String, AuditEvidenceContext.MethodRef> methods) {
        if (array == null || !array.isArray()) {
            return false;
        }
        int fallbackSequence = 0;
        for (JsonNode node : array) {
            if (steps.size() >= MAX_EVIDENCE_STEPS) {
                break;
            }
            if (node == null || node.isNull()) {
                continue;
            }
            StepView step;
            if (node.isTextual()) {
                step = new StepView(fallbackSequence++, null, null, null, null, null,
                        null, null, node.asText(), null, null, null, null, null,
                        null, null, null, null, null, null, null,
                        null, null, null, null, null, null, null, null, null);
            } else {
                Integer sequence = integer(node, "sequence");
                String logicalId = firstText(text(node, "logicalId"), text(node, "methodSignature"), null);
                JsonNode attributes = node.get("attributes");
                step = new StepView(
                        sequence != null ? sequence : fallbackSequence++,
                        text(node, "kind"),
                        text(node, "role"),
                        text(node, "file"),
                        integer(node, "line"),
                        text(node, "methodName"),
                        logicalId,
                        text(node, "taintState"),
                        firstText(text(node, "description"), text(node, "variable"), null),
                        firstText(text(node, "sourceKind"), text(attributes, "sourceKind"), null),
                        firstText(text(node, "provenance"), text(attributes, "provenance"), null),
                        firstText(text(node, "trustBoundary"), text(attributes, "trustBoundary"), null),
                        firstText(text(node, "securityContext"), text(attributes, "securityContext"), null),
                        firstText(jsonText(node, "criticalSlots"),
                                jsonText(attributes, "criticalSlots"), null),
                        firstText(text(node, "owner"), text(attributes, "owner"), null),
                        firstText(text(node, "descriptor"), text(attributes, "descriptor"), null),
                        firstText(jsonText(node, "resolvedTargets"),
                                jsonText(attributes, "resolvedTargets"), null),
                        firstText(text(node, "targetSetComplete"),
                                text(attributes, "targetSetComplete"), null),
                        firstText(text(node, "targetResolutionReason"),
                                text(attributes, "targetResolutionReason"), null),
                        firstText(text(node, "invokedName"), text(attributes, "invokedName"), null),
                        firstText(text(node, "descriptorValidation"),
                                text(attributes, "descriptorValidation"), null),
                        firstText(text(node, "controlFlowComplete"),
                                text(attributes, "controlFlowComplete"), null),
                        firstText(text(node, "cfgBlockCount"), text(attributes, "cfgBlockCount"), null),
                        firstText(text(node, "cfgEdgeCount"), text(attributes, "cfgEdgeCount"), null),
                        firstText(text(node, "exceptionalEdgeCount"),
                                text(attributes, "exceptionalEdgeCount"), null),
                        firstText(jsonText(node, "ssaVersions"), jsonText(attributes, "ssaVersions"), null),
                        firstText(text(node, "phiMergeCount"), text(attributes, "phiMergeCount"), null),
                        firstText(text(node, "filterStatus"), text(attributes, "filterStatus"), null),
                        firstText(text(node, "dominanceStatus"), text(attributes, "dominanceStatus"), null),
                        firstText(jsonText(node, "controlFlowDegradationReasons"),
                                jsonText(attributes, "controlFlowDegradationReasons"), null));
            }
            steps.add(step);
            addMethodRef(methods, step.sequence, step.logicalId, step.file,
                    step.line != null ? String.valueOf(step.line) : null,
                    step.methodName, firstText(step.role, step.kind, "PROPAGATION"), step.description);
        }
        return array.size() > steps.size();
    }

    private boolean collectRelatedMethods(JsonNode array,
                                          Map<String, AuditEvidenceContext.MethodRef> methods) {
        if (array == null || !array.isArray()) {
            return false;
        }
        for (JsonNode node : array) {
            if (methods.size() >= MAX_RELATED_METHODS) {
                return true;
            }
            if (node == null || node.isNull()) {
                continue;
            }
            if (node.isTextual()) {
                addMethodRef(methods, null, node.asText(), null, null, null,
                        "PROPAGATION", "evidence related method");
                continue;
            }
            addMethodRef(methods, integer(node, "sequence"),
                    firstText(text(node, "logicalSignature"), text(node, "logicalId"),
                            text(node, "methodSignature")),
                    text(node, "file"), text(node, "line"), text(node, "methodName"),
                    firstText(text(node, "role"), "PROPAGATION", null), text(node, "description"));
        }
        return false;
    }

    private void addMethodRef(Map<String, AuditEvidenceContext.MethodRef> methods,
                              Integer sequence,
                              String signature,
                              String file,
                              String line,
                              String methodName,
                              String role,
                              String description) {
        if (!StringUtils.hasText(signature)) {
            return;
        }
        String normalized = signature.trim();
        if (methods.containsKey(normalized)) {
            return;
        }
        methods.put(normalized, AuditEvidenceContext.MethodRef.builder()
                .sequence(sequence)
                .logicalSignature(normalized)
                .file(trimToNull(file))
                .line(trimToNull(line))
                .methodName(firstText(methodName,
                        CallChainSignatureNormalizer.effectiveMethodName(normalized), null))
                .role(trimToNull(role))
                .description(trimToNull(description))
                .build());
    }

    private String formatEvidence(FindingEvidence evidence,
                                  String schemaVersion,
                                  String proofStatus,
                                  boolean complete,
                                  String degradationReason,
                                  String reachabilityProof,
                                  List<StepView> steps) {
        StringBuilder text = new StringBuilder();
        text.append("evidenceId: ").append(evidence.getId()).append('\n');
        text.append("analysisRunId: ").append(firstText(evidence.getAnalysisRunId(), "unknown", null)).append('\n');
        text.append("schemaVersion: ").append(schemaVersion).append('\n');
        text.append("engine: ").append(firstText(evidence.getEngine(), "unknown", null)).append('\n');
        if (StringUtils.hasText(evidence.getEngineVersion())) {
            text.append("engineVersion: ").append(evidence.getEngineVersion().trim()).append('\n');
        }
        text.append("engineProofStatus: ").append(proofStatus).append('\n');
        if (evidence.getConfidenceScore() != null) {
            text.append("engineConfidence: ").append(evidence.getConfidenceScore()).append('\n');
        }
        text.append("evidenceComplete: ").append(complete).append('\n');
        text.append("degradationReason: ")
                .append(firstText(degradationReason, "none", null)).append('\n');
        // TODO-194：可达性证明单行摘要——模型可直接引用四事实而非重新推断
        if (reachabilityProof != null) {
            text.append("reachabilityProof: ").append(reachabilityProof).append('\n');
        }
        text.append("valueFlowSteps:\n");
        for (StepView step : steps) {
            text.append("- #").append(step.sequence != null ? step.sequence : "?");
            if (StringUtils.hasText(step.kind)) {
                text.append(' ').append(step.kind);
            }
            if (StringUtils.hasText(step.role)) {
                text.append(" role=").append(step.role);
            }
            if (StringUtils.hasText(step.logicalId)) {
                text.append(" method=").append(limit(step.logicalId, MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.owner)) {
                text.append(" owner=").append(limit(singleLine(step.owner), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.descriptor)) {
                text.append(" descriptor=")
                        .append(limit(singleLine(step.descriptor), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.invokedName)) {
                text.append(" invokedName=")
                        .append(limit(singleLine(step.invokedName), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.descriptorValidation)) {
                text.append(" descriptorValidation=")
                        .append(limit(singleLine(step.descriptorValidation), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.resolvedTargets)) {
                text.append(" resolvedTargets=")
                        .append(limit(singleLine(step.resolvedTargets), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.targetSetComplete)) {
                text.append(" targetSetComplete=").append(step.targetSetComplete);
            }
            if (StringUtils.hasText(step.targetResolutionReason)) {
                text.append(" targetResolutionReason=")
                        .append(limit(singleLine(step.targetResolutionReason), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.file)) {
                text.append(" location=").append(limit(step.file, MAX_STEP_TEXT_CHARS));
                if (step.line != null) {
                    text.append(':').append(step.line);
                }
            }
            if (StringUtils.hasText(step.taintState)) {
                text.append(" state=").append(step.taintState);
            }
            if (StringUtils.hasText(step.sourceKind)) {
                text.append(" sourceKind=").append(limit(singleLine(step.sourceKind), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.provenance)) {
                text.append(" provenance=").append(limit(singleLine(step.provenance), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.trustBoundary)) {
                text.append(" trustBoundary=")
                        .append(limit(singleLine(step.trustBoundary), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.securityContext)) {
                text.append(" securityContext=")
                        .append(limit(singleLine(step.securityContext), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.criticalSlots)) {
                text.append(" criticalSlots=")
                        .append(limit(singleLine(step.criticalSlots), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.controlFlowComplete)) {
                text.append(" controlFlowComplete=").append(step.controlFlowComplete);
            }
            if (StringUtils.hasText(step.cfgBlockCount)) {
                text.append(" cfgBlocks=").append(step.cfgBlockCount);
            }
            if (StringUtils.hasText(step.cfgEdgeCount)) {
                text.append(" cfgEdges=").append(step.cfgEdgeCount);
            }
            if (StringUtils.hasText(step.exceptionalEdgeCount)) {
                text.append(" exceptionalEdges=").append(step.exceptionalEdgeCount);
            }
            if (StringUtils.hasText(step.ssaVersions)) {
                text.append(" ssaVersions=")
                        .append(limit(singleLine(step.ssaVersions), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.phiMergeCount)) {
                text.append(" phiMerges=").append(step.phiMergeCount);
            }
            if (StringUtils.hasText(step.filterStatus)) {
                text.append(" filterStatus=").append(step.filterStatus);
            }
            if (StringUtils.hasText(step.dominanceStatus)) {
                text.append(" dominanceStatus=").append(step.dominanceStatus);
            }
            if (StringUtils.hasText(step.controlFlowDegradationReasons)) {
                text.append(" controlFlowDegradationReasons=")
                        .append(limit(singleLine(step.controlFlowDegradationReasons), MAX_STEP_TEXT_CHARS));
            }
            if (StringUtils.hasText(step.description)) {
                text.append(" description=").append(limit(singleLine(step.description), MAX_STEP_TEXT_CHARS));
            }
            text.append('\n');
        }
        return text.toString().trim();
    }

    /**
     * TODO-194：渲染私有方法可达性证明为单行摘要（kind/method/declaredIn/modifiers + 四计数）。
     * 无证明（节点缺失或非对象）返回 null。
     */
    private static String renderReachabilityProof(JsonNode finding) {
        if (finding == null || finding.isMissingNode() || finding.isNull()) {
            return null;
        }
        JsonNode proof = finding.get("reachabilityProof");
        if (proof == null || !proof.isObject()) {
            return null;
        }
        return singleLine("kind=" + firstText(text(proof, "kind"), "UNKNOWN", null)
                + " method=" + firstText(text(proof, "method"), "unknown", null)
                + " declaredIn=" + firstText(text(proof, "declaredIn"), "unknown", null)
                + " modifiers=" + firstText(text(proof, "modifiers"), "unknown", null)
                + " inClassCallSites=" + firstText(text(proof, "inClassCallSites"), "?", null)
                + " inClassInEdges=" + firstText(text(proof, "inClassInEdges"), "?", null)
                + " crossClassInEdges=" + firstText(text(proof, "crossClassInEdges"), "?", null)
                + " reflectionInEdges=" + firstText(text(proof, "reflectionInEdges"), "?", null));
    }

    private static boolean declaredComplete(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return false;
        }
        JsonNode direct = node.get("evidenceComplete");
        if (direct != null && direct.isBoolean()) {
            return direct.asBoolean();
        }
        JsonNode coverage = node.get("coverage");
        JsonNode complete = coverage != null ? coverage.get("complete") : null;
        return complete != null && complete.isBoolean() && complete.asBoolean();
    }

    private static String coverageReason(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode coverage = node.get("coverage");
        return firstText(text(coverage, "reason"), text(coverage, "degradationReason"), null);
    }

    private static JsonNode firstArray(JsonNode... candidates) {
        if (candidates == null) {
            return null;
        }
        for (JsonNode candidate : candidates) {
            if (candidate != null && candidate.isArray()) {
                return candidate;
            }
        }
        return null;
    }

    private static String text(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode value = node.get(field);
        return value != null && !value.isNull() ? trimToNull(value.asText()) : null;
    }

    private static String jsonText(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        return trimToNull(value.isValueNode() ? value.asText() : value.toString());
    }

    private static Integer integer(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        if (value.canConvertToInt()) {
            return Integer.valueOf(value.asInt());
        }
        try {
            return Integer.valueOf(value.asText());
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String appendReason(String existing, String reason) {
        if (!StringUtils.hasText(reason)) {
            return existing;
        }
        if (!StringUtils.hasText(existing)) {
            return reason;
        }
        if (existing.contains(reason)) {
            return existing;
        }
        return existing + "," + reason;
    }

    private static String firstText(String first, String second, String third) {
        if (StringUtils.hasText(first)) {
            return first.trim();
        }
        if (StringUtils.hasText(second)) {
            return second.trim();
        }
        return trimToNull(third);
    }

    private static String trimToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    private static String singleLine(String value) {
        return value != null ? value.replaceAll("\\s+", " ").trim() : null;
    }

    private static String limit(String value, int maxChars) {
        if (value == null || value.length() <= maxChars) {
            return value;
        }
        return value.substring(0, maxChars) + "...(truncated)";
    }

    private static final class StepView {
        final Integer sequence;
        final String kind;
        final String role;
        final String file;
        final Integer line;
        final String methodName;
        final String logicalId;
        final String taintState;
        final String description;
        final String sourceKind;
        final String provenance;
        final String trustBoundary;
        final String securityContext;
        final String criticalSlots;
        final String owner;
        final String descriptor;
        final String resolvedTargets;
        final String targetSetComplete;
        final String targetResolutionReason;
        final String invokedName;
        final String descriptorValidation;
        final String controlFlowComplete;
        final String cfgBlockCount;
        final String cfgEdgeCount;
        final String exceptionalEdgeCount;
        final String ssaVersions;
        final String phiMergeCount;
        final String filterStatus;
        final String dominanceStatus;
        final String controlFlowDegradationReasons;

        StepView(Integer sequence,
                 String kind,
                 String role,
                 String file,
                 Integer line,
                 String methodName,
                 String logicalId,
                 String taintState,
                 String description,
                 String sourceKind,
                 String provenance,
                 String trustBoundary,
                 String securityContext,
                 String criticalSlots,
                 String owner,
                 String descriptor,
                 String resolvedTargets,
                 String targetSetComplete,
                 String targetResolutionReason,
                 String invokedName,
                 String descriptorValidation,
                 String controlFlowComplete,
                 String cfgBlockCount,
                 String cfgEdgeCount,
                 String exceptionalEdgeCount,
                 String ssaVersions,
                 String phiMergeCount,
                 String filterStatus,
                 String dominanceStatus,
                 String controlFlowDegradationReasons) {
            this.sequence = sequence;
            this.kind = kind;
            this.role = role;
            this.file = file;
            this.line = line;
            this.methodName = methodName;
            this.logicalId = logicalId;
            this.taintState = taintState;
            this.description = description;
            this.sourceKind = sourceKind;
            this.provenance = provenance;
            this.trustBoundary = trustBoundary;
            this.securityContext = securityContext;
            this.criticalSlots = criticalSlots;
            this.owner = owner;
            this.descriptor = descriptor;
            this.resolvedTargets = resolvedTargets;
            this.targetSetComplete = targetSetComplete;
            this.targetResolutionReason = targetResolutionReason;
            this.invokedName = invokedName;
            this.descriptorValidation = descriptorValidation;
            this.controlFlowComplete = controlFlowComplete;
            this.cfgBlockCount = cfgBlockCount;
            this.cfgEdgeCount = cfgEdgeCount;
            this.exceptionalEdgeCount = exceptionalEdgeCount;
            this.ssaVersions = ssaVersions;
            this.phiMergeCount = phiMergeCount;
            this.filterStatus = filterStatus;
            this.dominanceStatus = dominanceStatus;
            this.controlFlowDegradationReasons = controlFlowDegradationReasons;
        }
    }
}
