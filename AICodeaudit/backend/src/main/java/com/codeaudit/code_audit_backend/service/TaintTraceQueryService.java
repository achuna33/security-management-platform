package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.finding.VulnNumberGenerator;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 污点追踪记录查询服务：解析 finding_evidence.evidence_json，
 * 以「调用链路（EvidenceStep 序列）+ 污点状态 + 评分分解」的结构返回，
 * 供污点追踪检查（taint-trace-check）分析使用。
 */
@Service
@RequiredArgsConstructor
public class TaintTraceQueryService {

    private final FindingEvidenceRepository findingEvidenceRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final ObjectMapper objectMapper;

    /**
     * 扫描运行级概览：每个漏洞一行，含链统计（来自 scoreBreakdown），不含完整链路。
     */
    public List<Map<String, Object>> overviewByRun(String analysisRunId, String proofStatus) {
        List<FindingEvidence> rows = StringUtils.hasText(proofStatus)
                ? findingEvidenceRepository.findByAnalysisRunIdAndProofStatusOrderByIdAsc(
                        analysisRunId, proofStatus.trim().toUpperCase())
                : findingEvidenceRepository.findByAnalysisRunIdOrderByIdAsc(analysisRunId);
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (FindingEvidence row : rows) {
            items.add(toOverviewItem(row));
        }
        return items;
    }

    /** 漏洞级概览（同一漏洞可能有多条证据记录）。 */
    public List<Map<String, Object>> overviewByVulnerability(Long vulnerabilityId) {
        List<Map<String, Object>> items = new ArrayList<Map<String, Object>>();
        for (FindingEvidence row : findingEvidenceRepository.findByVulnerabilityIdOrderByIdAsc(vulnerabilityId)) {
            items.add(toOverviewItem(row));
        }
        return items;
    }

    /**
     * 单条证据的完整明细：调用链路（逐跳污点状态）+ 评分分解 + 原始 callGraph。
     * 找不到记录时返回 null。
     */
    public Map<String, Object> detail(Long evidenceId) {
        return findingEvidenceRepository.findById(evidenceId)
                .map(this::toDetail)
                .orElse(null);
    }

    /**
     * 按漏洞编号查询完整明细（免鉴权接口专用）。找不到时返回 null。
     * 支持两种编号：平台统一编号 AVUL-{KIND}-{8位id}（经 project_findings 关联最新证据），
     * 以及证据级编号 VN-yyyyMMdd-XXXXXX（finding_evidence.vuln_no 直查）。
     */
    public Map<String, Object> detailByVulnNo(String vulnNo) {
        if (!StringUtils.hasText(vulnNo)) {
            return null;
        }
        String normalized = vulnNo.trim();
        if (VulnNumberGenerator.isValid(normalized)) {
            return detailByPlatformVulnNo(normalized);
        }
        return findingEvidenceRepository.findFirstByVulnNoOrderByIdDesc(normalized)
                .map(this::toDetail)
                .orElse(null);
    }

    /** AVUL 编号路径：project_findings.vuln_no → (projectId, fingerprint) → 最新一条证据；
     *  两套指纹体系不一致时，回退按标题中的方法名在项目证据里匹配。 */
    private Map<String, Object> detailByPlatformVulnNo(String vulnNo) {
        return projectFindingRepository.findByVulnNo(vulnNo)
                .map(finding -> {
                    Long projectId = finding.getProject() != null ? finding.getProject().getId() : null;
                    Optional<FindingEvidence> evidence = findingEvidenceRepository
                            .findFirstByProjectIdAndFindingFingerprintOrderByIdDesc(
                                    projectId, finding.getFingerprint());
                    String matchNote = null;
                    if (!evidence.isPresent() && projectId != null) {
                        String methodName = extractMethodName(finding.getTitle());
                        if (methodName != null) {
                            List<FindingEvidence> candidates = findingEvidenceRepository
                                    .findTop20ByProjectIdAndEvidenceJsonContainingOrderByIdDesc(
                                            projectId, methodName);
                            // 类名精确过滤：方法名在 Benchmark 这类项目里成百上千个类共有（doGet/doPost），
                            // 仅按方法名回退会抓到别的类的证据（张冠李戴）。
                            // 标题首段（类名/文件名）必须出现在证据 JSON 中才认为是同一发现。
                            String classToken = extractClassTokenFromTitle(finding.getTitle());
                            if (classToken != null) {
                                List<FindingEvidence> classMatched = new ArrayList<FindingEvidence>();
                                for (FindingEvidence candidate : candidates) {
                                    if (candidate.getEvidenceJson() != null
                                            && candidate.getEvidenceJson().contains(classToken)) {
                                        classMatched.add(candidate);
                                    }
                                }
                                candidates = classMatched;
                            }
                            if (!candidates.isEmpty()) {
                                // 同一方法可能命中多条规则（如上传/读取各一条）：
                                // 优先选证据 JSON 中含漏洞类型标签（标题末段）的那条，避免错配规则。
                                String vulnTypeLabel = extractVulnTypeLabel(finding.getTitle());
                                FindingEvidence selected = candidates.get(0);
                                if (vulnTypeLabel != null) {
                                    for (FindingEvidence candidate : candidates) {
                                        if (candidate.getEvidenceJson() != null
                                                && candidate.getEvidenceJson().contains(vulnTypeLabel)) {
                                            selected = candidate;
                                            break;
                                        }
                                    }
                                }
                                evidence = Optional.of(selected);
                                matchNote = "fingerprint 未匹配，按方法名 " + methodName + " 回退命中证据";
                            }
                            // 类名过滤后无候选：宁缺毋滥，走 evidenceMissing 提示，
                            // 不展示其他发现的证据（00008167 教训：展示别人的 100% 比没有证据更误导）
                        }
                    }
                    Map<String, Object> detail = evidence.map(this::toDetail)
                            .orElseGet(() -> new LinkedHashMap<String, Object>());
                    detail.put("vulnNo", finding.getVulnNo());
                    detail.put("findingStatus", finding.getStatus());
                    detail.put("severity", finding.getSeverity());
                    detail.put("title", finding.getTitle());
                    detail.put("occurrenceCount", finding.getOccurrenceCount());
                    detail.put("lastSeenAt",
                            finding.getLastSeenAt() != null ? finding.getLastSeenAt().toString() : null);
                    detail.put("aiAuditConclusion", finding.getAiAuditConclusion());
                    if (matchNote != null) {
                        detail.put("matchNote", matchNote);
                    }
                    if (!detail.containsKey("evidenceId")) {
                        detail.put("evidenceMissing",
                                "该漏洞尚无落库的污点证据（finding_evidence），无法提供调用链路");
                    }
                    return detail;
                })
                .orElse(null);
    }

    /** 标题形如 "AccountController.uploadAdminHeadImage.任意文件读取"，取第二段作为方法名。 */
    private String extractMethodName(String title) {
        return extractMethodNameFromTitle(title);
    }

    /** 带行号格式（VulnerabilityNaming.buildBaseName）形如 "xml.select:L74.SQL_INJECTION"，
     *  需剥离 ":L{line}" 后缀，否则回退匹配搜不到证据 JSON 中的方法名。 */
    static String extractMethodNameFromTitle(String title) {
        if (!StringUtils.hasText(title)) {
            return null;
        }
        String[] parts = title.trim().split("\\.");
        if (parts.length < 2 || !StringUtils.hasText(parts[1])) {
            return null;
        }
        return parts[1].replaceFirst(":L\\d+$", "").trim();
    }

    /** 标题末段为漏洞类型标签（如 "任意文件读取" / "任意文件上传漏洞"），用于回退匹配时区分规则。 */
    private String extractVulnTypeLabel(String title) {
        if (!StringUtils.hasText(title)) {
            return null;
        }
        String[] parts = title.trim().split("\\.");
        String last = parts[parts.length - 1];
        return parts.length >= 2 && StringUtils.hasText(last) ? last : null;
    }

    /**
     * 标题首段为类名/文件名 token（如 "AccountController" / "BenchmarkTest00021"），
     * 用于回退匹配的同类过滤：方法名在多类共有的项目中必须叠加类名约束才不会错配。
     * 首段为空或过短（<3 字符）时返回 null——不施加类名过滤（退化为原方法名匹配）。
     */
    static String extractClassTokenFromTitle(String title) {
        if (!StringUtils.hasText(title)) {
            return null;
        }
        String first = title.trim().split("\\.")[0];
        return StringUtils.hasText(first) && first.trim().length() > 2 ? first.trim() : null;
    }

    /** 历史数据兜底：缺失漏洞编号的记录在查询时补号并落库。 */
    private String ensureVulnNo(FindingEvidence row) {
        if (StringUtils.hasText(row.getVulnNo())) {
            return row.getVulnNo();
        }
        String vulnNo = FindingEvidencePersistenceService.generateVulnNo();
        row.setVulnNo(vulnNo);
        findingEvidenceRepository.save(row);
        return vulnNo;
    }

    private Map<String, Object> toOverviewItem(FindingEvidence row) {
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("vulnNo", ensureVulnNo(row));
        item.put("evidenceId", row.getId());
        item.put("analysisRunId", row.getAnalysisRunId());
        item.put("projectId", row.getProjectId());
        item.put("vulnerabilityId", row.getVulnerabilityId());
        item.put("ruleCode", row.getRuleCode());
        item.put("proofStatus", row.getProofStatus());
        item.put("confidenceScore", row.getConfidenceScore());
        item.put("degradationReason", row.getDegradationReason());

        JsonNode finding = parseFinding(row.getEvidenceJson());
        if (finding != null) {
            item.put("file", textOrNull(finding, "file"));
            item.put("line", finding.hasNonNull("line") ? finding.get("line").asInt() : null);
            item.put("methodName", textOrNull(finding, "methodName"));
            JsonNode breakdown = finding.get("scoreBreakdown");
            if (breakdown != null && breakdown.isObject()) {
                item.put("scoreBreakdown", objectMapper.convertValue(breakdown, Map.class));
            }
            JsonNode evidence = finding.get("evidence");
            item.put("chainStepCount", evidence != null && evidence.isArray() ? evidence.size() : 0);
        }
        return item;
    }

    private Map<String, Object> toDetail(FindingEvidence row) {
        Map<String, Object> detail = new LinkedHashMap<String, Object>();
        detail.put("vulnNo", ensureVulnNo(row));
        detail.put("evidenceId", row.getId());
        detail.put("analysisRunId", row.getAnalysisRunId());
        detail.put("projectId", row.getProjectId());
        detail.put("vulnerabilityId", row.getVulnerabilityId());
        detail.put("findingFingerprint", row.getFindingFingerprint());
        detail.put("engine", row.getEngine());
        detail.put("ruleCode", row.getRuleCode());
        detail.put("algorithmVersion", row.getAlgorithmVersion());
        detail.put("proofStatus", row.getProofStatus());
        detail.put("confidenceScore", row.getConfidenceScore());
        detail.put("degradationReason", row.getDegradationReason());
        detail.put("createdAt", row.getCreatedAt() != null ? row.getCreatedAt().toString() : null);

        JsonNode envelope = parseEnvelope(row.getEvidenceJson());
        if (envelope == null) {
            detail.put("parseError", "evidence_json 无法解析");
            return detail;
        }
        JsonNode finding = envelope.get("finding");
        if (finding != null && finding.isObject()) {
            // 调用链路：逐跳 sequence/kind/role/file/line/methodName/variable/taintState/description
            JsonNode evidence = finding.get("evidence");
            if (evidence != null && evidence.isArray()) {
                detail.put("callChain", objectMapper.convertValue(evidence, List.class));
            } else {
                detail.put("callChain", new ArrayList<Object>());
            }
            JsonNode breakdown = finding.get("scoreBreakdown");
            if (breakdown != null && breakdown.isObject()) {
                detail.put("scoreBreakdown", objectMapper.convertValue(breakdown, Map.class));
            }
            // 逐链污点轨迹（同一 sink 多路径）：供前端逐路径展示断点/断因/净化切断
            JsonNode chains = finding.get("chains");
            if (chains != null && chains.isArray()) {
                detail.put("chains", objectMapper.convertValue(chains, List.class));
            }
            detail.put("finding", objectMapper.convertValue(finding, Map.class));
        }
        JsonNode coverage = envelope.get("coverage");
        if (coverage != null && coverage.isObject()) {
            detail.put("coverage", objectMapper.convertValue(coverage, Map.class));
        }
        JsonNode callGraph = envelope.get("callGraph");
        if (callGraph != null && callGraph.isTextual()) {
            // callGraph 原始为字符串化的 Neo4j 关系 JSON，解析后再返回便于消费
            try {
                detail.put("callGraph", objectMapper.readValue(callGraph.asText(), Object.class));
            } catch (Exception e) {
                detail.put("callGraph", callGraph.asText());
            }
        }
        return detail;
    }

    private JsonNode parseEnvelope(String evidenceJson) {
        if (!StringUtils.hasText(evidenceJson)) {
            return null;
        }
        try {
            return objectMapper.readTree(evidenceJson);
        } catch (Exception e) {
            return null;
        }
    }

    private JsonNode parseFinding(String evidenceJson) {
        JsonNode envelope = parseEnvelope(evidenceJson);
        return envelope != null ? envelope.get("finding") : null;
    }

    private String textOrNull(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && value.isTextual() ? value.asText() : null;
    }
}
