package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Slf4j
public final class AiAuditAnswerParser {

    /** 兼容已闭合的 &lt;think&gt; / &lt;redacted_thinking&gt;。 */
    private static final Pattern THINK_CLOSED_PATTERN =
            Pattern.compile("(?is)<(?:think|redacted_thinking)\\b[^>]*>.*?</(?:think|redacted_thinking)>");
    /** 未闭合思考标签：从开标签到文末。 */
    private static final Pattern THINK_UNCLOSED_PATTERN =
            Pattern.compile("(?is)<(?:think|redacted_thinking)\\b[^>]*>(.*)$");

    private static final Pattern IS_VULNERABLE_PATTERN =
            Pattern.compile("(?is)\"is_vulnerable\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern STATUS_PATTERN =
            Pattern.compile("(?is)\"status\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern METHOD_PATTERN =
            Pattern.compile("(?is)\"method\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final Pattern NEED_MORE_INFORMATION_BOOLEAN_PATTERN = Pattern.compile(
            "(?is)[\"']?need_?more_?information[\"']?\\s*[:=]\\s*[\"']?(true|false)[\"']?");

    private static final Pattern REQUESTED_METHODS_ARRAY_PATTERN = Pattern.compile(
            "(?is)[\"']?requested_methods[\"']?\\s*[:=]\\s*\\[([^]]*)]");

    private static final Pattern SKILLS_USED_ARRAY_PATTERN = Pattern.compile(
            "(?is)[\"']?(?:skills_used|skills)[\"']?\\s*[:=]\\s*\\[([^]]*)]");

    private static final Pattern SKILL_ID_FIELD_PATTERN = Pattern.compile(
            "(?is)[\"']?(?:id|skill_id)[\"']?\\s*:\\s*[\"']([^\"']+)[\"']");

    private static final Pattern QUOTED_JSON_STRING_PATTERN = Pattern.compile(
            "\"((?:\\\\.|[^\"\\\\])*)\"");

    private static final int MAX_JSON_CANDIDATES = 32;

    private static final Pattern TEXT_FIELD_PATTERN = Pattern.compile(
            "(?ims)(?:^|\\n)\\s*(?:[-*]\\s*)?(is_vulnerable|isVulnerable|propagation_path|core_risk_file|call_stack_details|fix_suggestions|exploitation_steps|status|method|need_more_information|needMoreInformation|information_request_reason|more_information_reason|requested_methods)\\s*[:：]\\s*(.*?)\\s*(?=(?:\\n\\s*(?:[-*]\\s*)?(is_vulnerable|isVulnerable|propagation_path|core_risk_file|call_stack_details|fix_suggestions|exploitation_steps|status|method|need_more_information|needMoreInformation|information_request_reason|more_information_reason|requested_methods)\\s*[:：])|\\z)"
    );

    private static final List<String> POSITIVE_CONCLUSION_HINTS = Arrays.asList(
            "存在漏洞", "确认为漏洞", "漏洞成立", "是漏洞", "可被利用", "可以利用", "vulnerable", "true positive"
    );
    private static final List<String> NEGATIVE_CONCLUSION_HINTS = Arrays.asList(
            "不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "false positive", "not vulnerable", "no vulnerability"
    );
    private static final List<String> UNCERTAIN_CONCLUSION_HINTS = Arrays.asList(
            "还不确定", "无法确认", "需要更多代码", "需要补充代码", "insufficient context", "uncertain"
    );
    private static final List<String> REVIEW_CONCLUSION_HINTS = Arrays.asList(
            "需要人工复核", "人工复核", "needs_review", "needs review"
    );
    private static final Set<String> STRICT_TOP_LEVEL_FIELDS =
            unmodifiableLinkedSet(
                    "is_vulnerable",
                    "taint_source_ok",
                    "taint_source_evidence",
                    "reaches_sink_ok",
                    "reaches_sink_evidence",
                    "no_effective_sanitizer_ok",
                    "sanitizer_evidence",
                    "propagation_path",
                    "core_risk_file",
                    "call_stack_details",
                    "fix_suggestions",
                    "exploitation_steps",
                    "status",
                    "need_more_information",
                    "information_request_reason",
                    "requested_methods",
                    "method");
    private static final Set<String> STRICT_CALL_STACK_DETAIL_FIELDS =
            unmodifiableLinkedSet("file_path", "function_name", "code_snippet", "issue_description");
    private static final Set<String> STRICT_TRIAD_VALUES =
            unmodifiableLinkedSet("是", "否", "未知");
    private static final Set<String> STRICT_SUCCESS_CONCLUSIONS =
            unmodifiableLinkedSet("存在漏洞！", "不是漏洞！", "需要人工复核");
    private static final Set<String> STRICT_PROCESSING_CONCLUSIONS =
            unmodifiableLinkedSet("还不确定～");

    /** 终局判定白名单（2026-10 硬化）：短语必须作为 is_vulnerable 值的前缀出现。 */
    private static final String[] DEFINITE_POSITIVE_PREFIXES = {
            "存在漏洞", "确认为漏洞", "漏洞成立", "是漏洞", "vulnerable", "true positive"};
    private static final String[] DEFINITE_NEGATIVE_PREFIXES = {
            "不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "not vulnerable",
            "no vulnerability", "false positive"};
    /** 「还不确定」类中间态同样改为前缀匹配。 */
    private static final String[] UNCERTAIN_PREFIXES = {
            "还不确定", "无法确认", "需要更多代码", "需要补充代码",
            "insufficient context", "uncertain"};
    /** 单值长度上限：终局值是短语不是段落，超长一律不作为终局。 */
    private static final int DEFINITE_VALUE_MAX_CHARS = 24;

    private static boolean startsWithAny(String lowerValue, String[] prefixes) {
        for (String prefix : prefixes) {
            if (prefix != null && !prefix.isEmpty()
                    && lowerValue.startsWith(prefix.toLowerCase(java.util.Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    /** 值以白名单某短语为前缀时返回剥除该前缀后的剩余文本；不匹配返回 null。 */
    private static String stripMatchedPrefix(String lowerValue, String[] prefixes) {
        for (String prefix : prefixes) {
            if (prefix != null && !prefix.isEmpty()
                    && lowerValue.startsWith(prefix.toLowerCase(java.util.Locale.ROOT))) {
                return lowerValue.substring(prefix.length());
            }
        }
        return null;
    }

    public static boolean containsAnyOf(String lowerValue, String[] phrases) {
        for (String phrase : phrases) {
            if (phrase != null && !phrase.isEmpty()
                    && lowerValue.contains(phrase.toLowerCase(java.util.Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static Set<String> unmodifiableLinkedSet(String... values) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        if (values != null) {
            result.addAll(Arrays.asList(values));
        }
        return Collections.unmodifiableSet(result);
    }

    private AiAuditAnswerParser() {
    }

    /**
     * 终局极性权威判定(2026-10 终局解析统一):白名单前缀 + 剥前缀混合极性拒绝 + 长度上限。
     * 三个历史入口(normalizeConclusion/isTerminalConclusionValue/ParsedAiAnswer.hasDefinitiveConclusion
     * 以及 Orchestrator.isNegativeConclusion)一律委托本函数——此前各口 contains 子串推断不一致,
     * 被审代码注入"存在漏洞/不是漏洞"字样可扭曲归一与护栏判定。
     */
    public enum ConclusionPolarity {
        POSITIVE, NEGATIVE, NONE
    }

    public static ConclusionPolarity conclusionPolarity(String isVulnerableValue) {
        if (isVulnerableValue == null || isVulnerableValue.trim().isEmpty()) {
            return ConclusionPolarity.NONE;
        }
        String lower = isVulnerableValue.trim().toLowerCase(java.util.Locale.ROOT);
        if (lower.length() > DEFINITE_VALUE_MAX_CHARS) {
            return ConclusionPolarity.NONE;
        }
        String restAfterPositive = stripMatchedPrefix(lower, DEFINITE_POSITIVE_PREFIXES);
        String restAfterNegative = stripMatchedPrefix(lower, DEFINITE_NEGATIVE_PREFIXES);
        if (restAfterPositive != null
                && containsAnyOf(restAfterPositive, DEFINITE_NEGATIVE_PREFIXES)) {
            return ConclusionPolarity.NONE; // 混合极性:对抗性文本,交人工复核
        }
        if (restAfterNegative != null
                && containsAnyOf(restAfterNegative, DEFINITE_POSITIVE_PREFIXES)) {
            return ConclusionPolarity.NONE;
        }
        if (restAfterPositive != null) {
            return ConclusionPolarity.POSITIVE;
        }
        if (restAfterNegative != null) {
            return ConclusionPolarity.NEGATIVE;
        }
        return ConclusionPolarity.NONE;
    }

    /** 落库结论白名单三值。 */
    public static final String CONCLUSION_VULNERABLE = "存在漏洞！";
    public static final String CONCLUSION_NOT_VULNERABLE = "不是漏洞！";
    public static final String CONCLUSION_NEEDS_REVIEW = "需要人工复核";

    /**
     * 结论是否为可落库的终局值（存在/不是漏洞，或明确的人工复核）；
     * 「还不确定」等中间态与无法解析文本返回 false，调用方必须归并后才能落库。
     */
    public static boolean isTerminalConclusionValue(String conclusion) {
        if (isBlank(conclusion)) {
            return false;
        }
        // 2026-10 统一:前缀极性 + 人工复核关键词(前缀白名单优先,contains 仅保留
        // 给"需要人工复核"这类非极性终局词)
        String lower = conclusion.trim().toLowerCase();
        return conclusionPolarity(conclusion) != ConclusionPolarity.NONE
                || containsAny(lower, REVIEW_CONCLUSION_HINTS);
    }

    /**
     * 将模型结论归一为白名单三值之一（存在漏洞！/不是漏洞！/需要人工复核）。
     * 空白返回 null；「还不确定」等其余文本一律保守归并为「需要人工复核」。
     */
    public static String normalizeConclusion(String conclusion) {
        if (isBlank(conclusion)) {
            return null;
        }
        // 2026-10 统一:极性由前缀白名单权威判定——非白名单形态一律保守归并
        // 人工复核(原 contains 子串可被注入文本扭曲极性)
        ConclusionPolarity polarity = conclusionPolarity(conclusion);
        if (polarity == ConclusionPolarity.NEGATIVE) {
            return CONCLUSION_NOT_VULNERABLE;
        }
        if (polarity == ConclusionPolarity.POSITIVE) {
            return CONCLUSION_VULNERABLE;
        }
        return CONCLUSION_NEEDS_REVIEW;
    }

    public static ParsedAiAnswer parse(String fullAnswer) {
        if (fullAnswer == null || fullAnswer.trim().isEmpty()) {
            return ParsedAiAnswer.empty();
        }
        String cleanAnswer = stripThinkTags(fullAnswer.trim());
        String jsonStr = stripCodeFence(cleanAnswer);
        JSONObject strictJsonObject = parseStrictJsonObject(cleanAnswer);
        boolean strictJson = strictJsonObject != null;
        String isVulnerable = null;
        String propagationPath = null;
        String coreRiskFile = null;
        String callStackDetails = null;
        String fixSuggestions = null;
        String status = null;
        String method = null;
        boolean needMoreInformation = false;
        String informationRequestReason = null;
        String exploitationSteps = null;
        String pocHttpRequest = null;
        List<String> requestedMethods = new ArrayList<>();
        List<String> skillsUsed = new ArrayList<>();
        try {
            JSONObject aiResult = parseJsonObject(jsonStr);
            if (aiResult != null) {
                // 工作流终态可能重复携带整段 JSON。保存可解析的 canonical JSON，避免控制文本污染落库内容。
                if (hasAuditShape(aiResult)) {
                    cleanAnswer = JSON.toJSONString(aiResult);
                    jsonStr = cleanAnswer;
                }
                isVulnerable = firstNonBlank(
                        aiResult.getString("is_vulnerable"),
                        aiResult.getString("isVulnerable"));
                if (isBlank(isVulnerable)
                        && containsAny(aiResult.getString("decision"), REVIEW_CONCLUSION_HINTS)) {
                    isVulnerable = "需要人工复核";
                }
                propagationPath = aiResult.getString("propagation_path");
                coreRiskFile = aiResult.getString("core_risk_file");
                callStackDetails = objectToCompactText(aiResult.get("call_stack_details"));
                fixSuggestions = objectToCompactText(aiResult.get("fix_suggestions"));
                exploitationSteps = objectToCompactText(aiResult.get("exploitation_steps"));
                pocHttpRequest = aiResult.getString("poc_http_request");
                status = aiResult.getString("status");
                method = aiResult.getString("method");
                needMoreInformation = booleanValue(aiResult, "need_more_information", "needMoreInformation");
                informationRequestReason = firstNonBlank(
                        aiResult.getString("information_request_reason"),
                        aiResult.getString("more_information_reason"));
                requestedMethods.addAll(stringArray(aiResult.get("requested_methods")));
                requestedMethods.addAll(stringArray(aiResult.get("methods")));
                String requestedMethod = firstNonBlank(
                        aiResult.getString("requested_method"), aiResult.getString("method"));
                if (requestedMethods.isEmpty() && !isBlank(requestedMethod)
                        && (needMoreInformation || "processing".equalsIgnoreCase(status))) {
                    requestedMethods.add(requestedMethod);
                }
            }
        } catch (Exception jsonEx) {
            log.warn("AI结果JSON解析失败，将尝试正则/文本兜底: {} preview={}",
                    jsonEx.getMessage(), previewForLog(jsonStr, 300));
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = unescapeJsonString(matchFirst(IS_VULNERABLE_PATTERN, jsonStr));
        }
        if (isBlank(status)) {
            status = unescapeJsonString(matchFirst(STATUS_PATTERN, jsonStr));
        }
        if (isBlank(method)) {
            method = unescapeJsonString(matchFirst(METHOD_PATTERN, jsonStr));
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = extractTextField(jsonStr, "is_vulnerable", "isVulnerable");
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = extractStructuredField(jsonStr,
                    "is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞");
        }
        if (isBlank(propagationPath)) {
            propagationPath = extractTextField(jsonStr, "propagation_path");
        }
        if (isBlank(propagationPath)) {
            propagationPath = extractStructuredField(jsonStr, "propagation_path", "传播路径", "调用路径");
        }
        if (isBlank(coreRiskFile)) {
            coreRiskFile = extractTextField(jsonStr, "core_risk_file");
        }
        if (isBlank(coreRiskFile)) {
            coreRiskFile = extractStructuredField(jsonStr, "core_risk_file", "核心风险文件", "关键文件", "风险文件");
        }
        if (isBlank(callStackDetails)) {
            callStackDetails = extractTextField(jsonStr, "call_stack_details");
        }
        if (isBlank(callStackDetails)) {
            callStackDetails = extractStructuredField(jsonStr,
                    "call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence");
        }
        if (isBlank(fixSuggestions)) {
            fixSuggestions = extractTextField(jsonStr, "fix_suggestions");
        }
        if (isBlank(fixSuggestions)) {
            fixSuggestions = firstNonBlank(
                    extractStructuredField(jsonStr, "fix_suggestions", "修复建议", "修复方案"),
                    extractStructuredField(jsonStr, "recommendation", "建议", "处置建议"));
        }
        if (isBlank(exploitationSteps)) {
            // 利用方式（PoC）宽松提取：与 matchStructuredLabel 别名表同源——
            // Markdown/纯文本终局也可能携带可复现利用步骤（一致性门按内容判空，不按载体）
            exploitationSteps = firstNonBlank(
                    extractTextField(jsonStr, "exploitation_steps", "exploitationSteps"),
                    extractStructuredField(jsonStr,
                            "exploitation_steps", "exploitationSteps", "利用方式", "利用步骤",
                            "PoC", "poc_steps", "复现步骤"));
        }
        if (isBlank(pocHttpRequest)) {
            // 可利用数据包（原始 HTTP 请求报文，{{host}} 占位）：仅 HTTP 入口确认漏洞有值
            pocHttpRequest = firstNonBlank(
                    extractTextField(jsonStr, "poc_http_request", "pocHttpRequest"),
                    extractStructuredField(jsonStr,
                            "poc_http_request", "pocHttpRequest", "HTTP请求数据包", "请求数据包", "原始请求"));
        }
        if (isBlank(status)) {
            status = extractTextField(jsonStr, "status");
        }
        if (isBlank(status)) {
            status = extractStructuredField(jsonStr, "status", "状态");
        }
        if (isBlank(method)) {
            method = extractTextField(jsonStr, "method");
        }
        if (isBlank(method)) {
            method = extractStructuredField(jsonStr, "method", "方法", "风险方法");
        }
        String requestFlag = firstNonBlank(
                extractTextField(jsonStr, "need_more_information", "needMoreInformation"),
                extractStructuredField(jsonStr, "是否需要更多信息", "需要更多信息"));
        if (!needMoreInformation && requestFlag != null) {
            needMoreInformation = "true".equalsIgnoreCase(requestFlag.trim())
                    || requestFlag.contains("是");
        }
        if (requestedMethods.isEmpty()) {
            String methodsText = firstNonBlank(
                    extractTextField(jsonStr, "requested_methods"),
                    extractStructuredField(jsonStr, "请求方法", "需要的方法", "补充方法"));
            requestedMethods.addAll(stringArray(methodsText));
        }
        if (isBlank(informationRequestReason)) {
            informationRequestReason = firstNonBlank(
                    extractTextField(jsonStr, "information_request_reason", "more_information_reason"),
                    extractStructuredField(jsonStr, "信息需求原因", "需要更多信息原因", "补充原因"));
        }
        if (!needMoreInformation) {
            Boolean looseNeedMore = extractLooseNeedMoreInformation(jsonStr);
            if (Boolean.TRUE.equals(looseNeedMore)
                    || containsAny(jsonStr.toLowerCase(),
                    Arrays.asList("need_more_information: true", "need_more_information=true",
                            "needmoreinformation: true", "需要更多信息: 是"))) {
                needMoreInformation = true;
            }
        }
        if (requestedMethods.isEmpty()) {
            requestedMethods.addAll(extractLooseRequestedMethods(jsonStr));
        }
        if (requestedMethods.isEmpty() && !isBlank(method)
                && (needMoreInformation || "processing".equalsIgnoreCase(status))) {
            requestedMethods.add(method);
        }
        if (skillsUsed.isEmpty()) {
            skillsUsed.addAll(extractLooseSkillIds(jsonStr));
        }
        if (isBlank(isVulnerable)) {
            isVulnerable = inferConclusionFromText(cleanAnswer);
        }
        requestedMethods = uniqueStrings(requestedMethods);
        NeedMoreNormalization normalized = normalizeNeedMoreConsistency(
                isVulnerable, status, needMoreInformation, informationRequestReason,
                requestedMethods, method);
        isVulnerable = normalized.isVulnerable;
        status = normalized.status;
        needMoreInformation = normalized.needMoreInformation;
        informationRequestReason = normalized.informationRequestReason;
        requestedMethods = normalized.requestedMethods;
        method = normalized.method;
        if (normalized.rewritten) {
            String rewritten = rewriteAuditJsonFields(cleanAnswer,
                    isVulnerable, status, needMoreInformation, informationRequestReason,
                    requestedMethods, method);
            if (!isBlank(rewritten)) {
                cleanAnswer = rewritten;
                JSONObject rewrittenObject = parseStrictJsonObject(cleanAnswer);
                strictJson = rewrittenObject != null;
            }
        }
        return new ParsedAiAnswer(
                cleanAnswer,
                blankToNull(isVulnerable),
                blankToNull(propagationPath),
                blankToNull(coreRiskFile),
                blankToNull(callStackDetails),
                blankToNull(fixSuggestions),
                blankToNull(exploitationSteps),
                blankToNull(pocHttpRequest),
                blankToNull(status),
                blankToNull(method),
                needMoreInformation,
                blankToNull(informationRequestReason),
                requestedMethods,
                strictJson,
                uniqueStrings(skillsUsed)
        );
    }

    /**
     * 纠偏模型常见非法组合：
     * <ul>
     *   <li>「需要人工复核」+ 点名方法 → 视为缺码，改写为「还不确定～」+ processing</li>
     *   <li>「需要人工复核」+ need_more/processing 但未点名方法 → 收束为终局 success</li>
     *   <li>need_more=true 但未点名任何方法（且非「还不确定」引导场景）→ 同上收束</li>
     * </ul>
     * 「还不确定～」+ need_more + 空 methods 保留原样，供编排层发送引导补全。
     */
    static NeedMoreNormalization normalizeNeedMoreConsistency(String isVulnerable,
                                                              String status,
                                                              boolean needMoreInformation,
                                                              String informationRequestReason,
                                                              List<String> requestedMethods,
                                                              String method) {
        List<String> methods = requestedMethods != null
                ? new ArrayList<>(requestedMethods) : new ArrayList<>();
        String conclusion = isVulnerable;
        String normalizedStatus = status;
        boolean needMore = needMoreInformation;
        String reason = informationRequestReason;
        String singleMethod = method;
        boolean rewritten = false;

        String lowerConclusion = conclusion != null ? conclusion.toLowerCase() : "";
        boolean hasHints = !methods.isEmpty() || !isBlank(singleMethod);
        boolean needsReview = containsAny(lowerConclusion, REVIEW_CONCLUSION_HINTS)
                && !containsAny(lowerConclusion, UNCERTAIN_CONCLUSION_HINTS);
        boolean uncertain = containsAny(lowerConclusion, UNCERTAIN_CONCLUSION_HINTS);
        boolean definitive = containsAny(lowerConclusion, POSITIVE_CONCLUSION_HINTS)
                || containsAny(lowerConclusion, NEGATIVE_CONCLUSION_HINTS);

        if (definitive) {
            boolean dirty = needMore
                    || (normalizedStatus != null && !"success".equalsIgnoreCase(normalizedStatus))
                    || !methods.isEmpty()
                    || !isBlank(singleMethod)
                    || !isBlank(reason);
            if (!dirty) {
                return new NeedMoreNormalization(conclusion,
                        normalizedStatus != null ? normalizedStatus : "success",
                        false, reason, methods, singleMethod, false);
            }
            return new NeedMoreNormalization(conclusion, "success", false, null,
                    Collections.emptyList(), null, true);
        }

        if (needsReview) {
            if (hasHints) {
                // 旧协议：用「需要人工复核」表示还要代码 → 改写为还不确定～
                String fixedReason = !isBlank(reason)
                        ? reason
                        : "缺点名方法实现，需补码后继续核对三条件";
                return new NeedMoreNormalization(
                        "还不确定～", "processing", true, fixedReason,
                        methods, blankToNull(singleMethod), true);
            }
            boolean dirty = needMore
                    || !"success".equalsIgnoreCase(normalizedStatus)
                    || !isBlank(reason)
                    || !methods.isEmpty()
                    || !isBlank(singleMethod);
            // 声称还要信息却未点名方法：不合理，收束为真正的终局人工复核
            return new NeedMoreNormalization(
                    CONCLUSION_NEEDS_REVIEW, "success", false, null,
                    Collections.emptyList(), null, dirty);
        }

        // need_more=true 但完全未点名方法：除「还不确定」留给引导外，收束终局复核
        if (needMore && !hasHints && !uncertain) {
            return new NeedMoreNormalization(
                    CONCLUSION_NEEDS_REVIEW, "success", false, null,
                    Collections.emptyList(), null, true);
        }

        return new NeedMoreNormalization(conclusion, normalizedStatus, needMore, reason,
                methods, singleMethod, rewritten);
    }

    private static String rewriteAuditJsonFields(String cleanAnswer,
                                                 String isVulnerable,
                                                 String status,
                                                 boolean needMoreInformation,
                                                 String informationRequestReason,
                                                 List<String> requestedMethods,
                                                 String method) {
        JSONObject object = parseJsonObject(stripCodeFence(cleanAnswer));
        if (object == null || !hasAuditShape(object)) {
            return null;
        }
        object.put("is_vulnerable", isVulnerable != null ? isVulnerable : "");
        object.put("status", status != null ? status : "success");
        object.put("need_more_information", needMoreInformation);
        object.put("information_request_reason",
                informationRequestReason != null ? informationRequestReason : "");
        object.put("requested_methods", requestedMethods != null
                ? new JSONArray(requestedMethods) : new JSONArray());
        object.put("method", method != null ? method : "");
        return JSON.toJSONString(object);
    }

    static final class NeedMoreNormalization {
        final String isVulnerable;
        final String status;
        final boolean needMoreInformation;
        final String informationRequestReason;
        final List<String> requestedMethods;
        final String method;
        final boolean rewritten;

        NeedMoreNormalization(String isVulnerable, String status, boolean needMoreInformation,
                              String informationRequestReason, List<String> requestedMethods,
                              String method, boolean rewritten) {
            this.isVulnerable = isVulnerable;
            this.status = status;
            this.needMoreInformation = needMoreInformation;
            this.informationRequestReason = informationRequestReason;
            this.requestedMethods = requestedMethods != null
                    ? Collections.unmodifiableList(new ArrayList<>(requestedMethods))
                    : Collections.emptyList();
            this.method = method;
            this.rewritten = rewritten;
        }
    }

    /** 日志预览：压缩空白并截断，避免刷屏。 */
    public static String previewForLog(String text, int maxChars) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String compact = text.replaceAll("\\s+", " ").trim();
        if (compact.length() <= maxChars) {
            return compact;
        }
        return compact.substring(0, maxChars) + "...(truncated)";
    }

    /**
     * 去掉思考标签：优先保留 </think> 之后的正文；
     * 若全文都在思考标签内（含未闭合），则提取标签内正文，避免落库为空。
     */
    static String stripThinkTags(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String withoutClosed = THINK_CLOSED_PATTERN.matcher(text).replaceAll("").trim();
        if (!withoutClosed.isEmpty()) {
            Matcher unclosed = THINK_UNCLOSED_PATTERN.matcher(withoutClosed);
            if (unclosed.find()) {
                String body = unclosed.group(1);
                return body != null ? body.trim() : "";
            }
            return withoutClosed;
        }
        // 全文均在已闭合 think 内：回收标签内正文
        Matcher inner = Pattern.compile(
                "(?is)<(?:think|redacted_thinking)\\b[^>]*>(.*?)</(?:think|redacted_thinking)>").matcher(text);
        StringBuilder recovered = new StringBuilder();
        while (inner.find()) {
            String part = inner.group(1);
            if (part == null || part.trim().isEmpty()) {
                continue;
            }
            if (recovered.length() > 0) {
                recovered.append('\n');
            }
            recovered.append(part.trim());
        }
        return recovered.toString().trim();
    }

    private static String stripCodeFence(String text) {
        if (text == null) {
            return "";
        }
        String jsonStr = text.trim();
        if (jsonStr.startsWith("```")) {
            jsonStr = jsonStr.replaceAll("(?s)^```[a-zA-Z0-9_-]*\\s*", "");
            jsonStr = jsonStr.replaceAll("(?s)```\\s*$", "");
            jsonStr = jsonStr.trim();
        }
        return jsonStr;
    }

    private static JSONObject parseJsonObject(String jsonStr) {
        if (jsonStr == null || jsonStr.isEmpty()) {
            return null;
        }
        try {
            JSONObject direct = JSONObject.parseObject(jsonStr);
            JSONObject nested = findAuditObject(direct, 0);
            if (nested != null) {
                return nested;
            }
        } catch (Exception ignored) {
            // fall through
        }
        JSONObject best = null;
        int bestScore = 0;
        int candidates = 0;
        for (int start = jsonStr.indexOf('{'); start >= 0 && candidates < MAX_JSON_CANDIDATES;
             start = jsonStr.indexOf('{', start + 1)) {
            int end = findJsonObjectEnd(jsonStr, start);
            if (end <= start) {
                continue;
            }
            candidates++;
            try {
                JSONObject candidate = JSONObject.parseObject(jsonStr.substring(start, end + 1));
                JSONObject auditObject = findAuditObject(candidate, 0);
                int score = auditFieldScore(auditObject);
                if (score >= bestScore && score > 0) {
                    best = auditObject;
                    bestScore = score;
                }
            } catch (Exception ignored) {
                // Continue scanning after malformed workflow/control text.
            }
        }
        return best;
    }

    /**
     * 仅接受正文整体为严格审计 JSON 的结果。这里故意不剥离代码围栏或扫描嵌套对象，
     * 以便模型输出自然语言、Markdown、工作流控制文本或部分 JSON 时不会被误判为合格。
     */
    private static JSONObject parseStrictJsonObject(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        String trimmed = text.trim();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            return null;
        }
        try {
            JSONObject object = JSONObject.parseObject(trimmed);
            return isStrictJsonObject(object) ? object : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean isStrictJsonObject(JSONObject object) {
        if (object == null || !STRICT_TOP_LEVEL_FIELDS.equals(object.keySet())) {
            return false;
        }
        for (String field : STRICT_TOP_LEVEL_FIELDS) {
            if (object.get(field) == null) {
                return false;
            }
        }

        String[] stringFields = new String[] {
                "is_vulnerable",
                "taint_source_ok",
                "taint_source_evidence",
                "reaches_sink_ok",
                "reaches_sink_evidence",
                "no_effective_sanitizer_ok",
                "sanitizer_evidence",
                "propagation_path",
                "core_risk_file",
                "fix_suggestions",
                "exploitation_steps",
                "information_request_reason",
                "method"
        };
        for (String field : stringFields) {
            if (!(object.get(field) instanceof String)) {
                return false;
            }
        }
        if (!(object.get("status") instanceof String)
                || !(object.get("need_more_information") instanceof Boolean)) {
            return false;
        }

        Object requestedMethodsValue = object.get("requested_methods");
        if (!(requestedMethodsValue instanceof JSONArray)) {
            return false;
        }
        JSONArray requestedMethods = (JSONArray) requestedMethodsValue;
        for (Object method : requestedMethods) {
            if (!(method instanceof String) || isBlank((String) method)) {
                return false;
            }
        }

        Object callStackValue = object.get("call_stack_details");
        if (!(callStackValue instanceof JSONArray)) {
            return false;
        }
        JSONArray callStackDetails = (JSONArray) callStackValue;
        for (Object detailValue : callStackDetails) {
            if (!(detailValue instanceof JSONObject)) {
                return false;
            }
            JSONObject detail = (JSONObject) detailValue;
            if (!STRICT_CALL_STACK_DETAIL_FIELDS.equals(detail.keySet())) {
                return false;
            }
            for (String field : STRICT_CALL_STACK_DETAIL_FIELDS) {
                if (!(detail.get(field) instanceof String)) {
                    return false;
                }
            }
        }

        String conclusion = (String) object.get("is_vulnerable");
        String source = (String) object.get("taint_source_ok");
        String sink = (String) object.get("reaches_sink_ok");
        String sanitizer = (String) object.get("no_effective_sanitizer_ok");
        if (!STRICT_TRIAD_VALUES.contains(source)
                || !STRICT_TRIAD_VALUES.contains(sink)
                || !STRICT_TRIAD_VALUES.contains(sanitizer)) {
            return false;
        }

        String status = (String) object.get("status");
        boolean needMoreInformation = (Boolean) object.get("need_more_information");
        boolean allTaintConditionsTrue = "是".equals(source)
                && "是".equals(sink)
                && "是".equals(sanitizer);
        boolean hasExplicitlyFalseCondition = "否".equals(source)
                || "否".equals(sink)
                || "否".equals(sanitizer);

        if ("success".equals(status)) {
            if (!STRICT_SUCCESS_CONCLUSIONS.contains(conclusion)
                    || needMoreInformation
                    || !requestedMethods.isEmpty()
                    || !isBlank((String) object.get("method"))) {
                return false;
            }
            if (allTaintConditionsTrue && !"存在漏洞！".equals(conclusion)) {
                return false;
            }
            if ("存在漏洞！".equals(conclusion) && !allTaintConditionsTrue) {
                return false;
            }
            // 利用方式一致性门：确认漏洞却未给可复现利用步骤 → 不算合格严格 JSON，
            // 触发结构化补全（STRUCTURED_REPAIR_PROMPT 会重申「利用方式输出要求」）。
            if ("存在漏洞！".equals(conclusion)
                    && isBlank((String) object.get("exploitation_steps"))) {
                return false;
            }
            if ("不是漏洞！".equals(conclusion)
                    && (!hasExplicitlyFalseCondition
                    || !hasEvidenceForFalseCondition(object, source, sink, sanitizer))) {
                return false;
            }
            return true;
        }

        if ("processing".equals(status)) {
            if (!STRICT_PROCESSING_CONCLUSIONS.contains(conclusion)) {
                return false;
            }
            // 分段普通中间轮可以不请求具体方法；明确请求补码时必须给出完整请求信息。
            if (requestedMethods.isEmpty()) {
                return !needMoreInformation
                        && isBlank((String) object.get("information_request_reason"));
            }
            return needMoreInformation
                    && !isBlank((String) object.get("information_request_reason"));
        }
        return false;
    }

    private static boolean hasEvidenceForFalseCondition(JSONObject object,
                                                         String source,
                                                         String sink,
                                                         String sanitizer) {
        if ("否".equals(source) && isBlank((String) object.get("taint_source_evidence"))) {
            return false;
        }
        if ("否".equals(sink) && isBlank((String) object.get("reaches_sink_evidence"))) {
            return false;
        }
        return !"否".equals(sanitizer)
                || !isBlank((String) object.get("sanitizer_evidence"));
    }

    private static JSONObject findAuditObject(Object value, int depth) {
        if (value == null || depth > 4) {
            return null;
        }
        if (value instanceof JSONObject) {
            JSONObject object = (JSONObject) value;
            if (hasAuditShape(object)) {
                return object;
            }
            for (Object child : object.values()) {
                JSONObject nested = findAuditObject(child, depth + 1);
                if (nested != null) {
                    return nested;
                }
            }
            return null;
        }
        if (value instanceof JSONArray) {
            for (Object child : (JSONArray) value) {
                JSONObject nested = findAuditObject(child, depth + 1);
                if (nested != null) {
                    return nested;
                }
            }
            return null;
        }
        if (value instanceof String) {
            try {
                return findAuditObject(JSONObject.parseObject((String) value), depth + 1);
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    private static boolean hasAuditShape(JSONObject object) {
        return auditFieldScore(object) > 0;
    }

    private static int auditFieldScore(JSONObject object) {
        if (object == null) {
            return 0;
        }
        int score = 0;
        if (object.containsKey("is_vulnerable") || object.containsKey("isVulnerable")) {
            score += 8;
        }
        if (object.containsKey("need_more_information") || object.containsKey("needMoreInformation")) {
            score += 6;
        }
        if (object.containsKey("requested_methods") || object.containsKey("requested_method")) {
            score += 6;
        }
        if (object.containsKey("status")) {
            score += 2;
        }
        if (object.containsKey("method")) {
            score += 1;
        }
        return score;
    }

    private static int findJsonObjectEnd(String value, int start) {
        boolean inString = false;
        boolean escaped = false;
        int depth = 0;
        for (int i = start; i < value.length(); i++) {
            char current = value.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (current == '\\') {
                    escaped = true;
                } else if (current == '"') {
                    inString = false;
                }
                continue;
            }
            if (current == '"') {
                inString = true;
            } else if (current == '{') {
                depth++;
            } else if (current == '}') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String matchFirst(Pattern pattern, String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return null;
    }

    private static String extractTextField(String text, String... targetNames) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        List<String> nameList = Arrays.asList(targetNames);
        Matcher matcher = TEXT_FIELD_PATTERN.matcher(text);
        while (matcher.find()) {
            String fieldName = matcher.group(1);
            if (!nameList.contains(fieldName)) {
                continue;
            }
            return normalizeTextFieldValue(matcher.group(2));
        }
        return null;
    }

    private static String normalizeTextFieldValue(String value) {
        if (value == null) {
            return null;
        }
        String normalized = value.trim();
        if ((normalized.startsWith("```") && normalized.endsWith("```"))
                || (normalized.startsWith("`") && normalized.endsWith("`"))) {
            normalized = stripCodeFence(normalized);
        }
        return normalized.trim();
    }

    private static String extractStructuredField(String text, String... labels) {
        if (text == null || text.trim().isEmpty() || labels == null || labels.length == 0) {
            return null;
        }
        Map<String, String> extracted = extractStructuredFields(text);
        for (String label : labels) {
            String value = extracted.get(label);
            if (!isBlank(value)) {
                return value;
            }
        }
        return null;
    }

    private static Map<String, String> extractStructuredFields(String text) {
        Map<String, String> result = new LinkedHashMap<String, String>();
        String[] lines = text.split("\\r?\\n");
        String currentLabel = null;
        StringBuilder buffer = new StringBuilder();
        for (String line : lines) {
            String normalized = normalizeFieldLine(line);
            String matchedLabel = matchStructuredLabel(normalized);
            if (matchedLabel != null) {
                flushStructuredField(result, currentLabel, buffer);
                currentLabel = matchedLabel;
                buffer.setLength(0);
                String rest = extractFieldRest(normalized, matchedLabel);
                if (!isBlank(rest)) {
                    buffer.append(rest.trim());
                }
                continue;
            }
            if (currentLabel == null) {
                continue;
            }
            if (!line.trim().isEmpty()) {
                if (buffer.length() > 0) {
                    buffer.append('\n');
                }
                buffer.append(line.trim());
            } else if (buffer.length() > 0) {
                buffer.append('\n');
            }
        }
        flushStructuredField(result, currentLabel, buffer);
        return result;
    }

    private static void flushStructuredField(Map<String, String> result, String currentLabel, StringBuilder buffer) {
        if (currentLabel == null) {
            return;
        }
        String value = normalizeTextFieldValue(buffer.toString());
        if (!isBlank(value) && !result.containsKey(currentLabel)) {
            result.put(currentLabel, value);
        }
    }

    private static String normalizeFieldLine(String line) {
        if (line == null) {
            return "";
        }
        return line
                .replaceFirst("^\\s*[-*+]\\s*", "")
                .replaceFirst("^\\s*\\d+[.)]\\s*", "")
                .replaceFirst("^\\s*#{1,6}\\s*", "")
                .replace("**", "")
                .replace("__", "")
                .trim();
    }

    private static String matchStructuredLabel(String normalizedLine) {
        if (normalizedLine == null || normalizedLine.isEmpty()) {
            return null;
        }
        String[] labels = new String[] {
                "is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞",
                "propagation_path", "传播路径", "调用路径",
                "core_risk_file", "核心风险文件", "关键文件", "风险文件",
                "call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence",
                "fix_suggestions", "修复建议", "修复方案",
                "exploitation_steps", "利用方式", "利用步骤", "PoC", "poc_steps", "复现步骤",
                "poc_http_request", "HTTP请求数据包", "请求数据包", "原始请求",
                "recommendation", "建议", "处置建议",
                "status", "状态",
                "method", "方法", "风险方法",
                "need_more_information", "needMoreInformation", "information_request_reason",
                "more_information_reason", "requested_methods"
        };
        for (String label : labels) {
            Pattern pattern = Pattern.compile("^" + Pattern.quote(label) + "\\s*[:：].*$", Pattern.CASE_INSENSITIVE);
            if (pattern.matcher(normalizedLine).matches()) {
                return label;
            }
        }
        return null;
    }

    private static String extractFieldRest(String normalizedLine, String label) {
        if (normalizedLine == null || label == null) {
            return null;
        }
        Matcher matcher = Pattern.compile("^" + Pattern.quote(label) + "\\s*[:：]\\s*(.*)$",
                Pattern.CASE_INSENSITIVE).matcher(normalizedLine);
        if (matcher.matches()) {
            return matcher.group(1);
        }
        return null;
    }

    private static String inferConclusionFromText(String text) {
        if (isBlank(text)) {
            return null;
        }
        String lower = text.toLowerCase();
        if (containsAny(lower, REVIEW_CONCLUSION_HINTS)) {
            return "需要人工复核";
        }
        if (containsAny(lower, UNCERTAIN_CONCLUSION_HINTS)) {
            return "还不确定";
        }
        if (containsAny(lower, NEGATIVE_CONCLUSION_HINTS)) {
            return "不是漏洞";
        }
        if (containsAny(lower, POSITIVE_CONCLUSION_HINTS)) {
            return "存在漏洞";
        }
        return null;
    }

    private static boolean containsAny(String text, List<String> parts) {
        if (text == null || parts == null) {
            return false;
        }
        for (String part : parts) {
            if (part != null && !part.isEmpty() && text.contains(part.toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    private static String objectToCompactText(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof String) {
            return ((String) value).trim();
        }
        return String.valueOf(value).trim();
    }

    private static boolean booleanValue(JSONObject object, String... names) {
        if (object == null || names == null) {
            return false;
        }
        for (String name : names) {
            Object value = object.get(name);
            if (value instanceof Boolean) {
                return (Boolean) value;
            }
            if (value != null && "true".equalsIgnoreCase(String.valueOf(value).trim())) {
                return true;
            }
        }
        return false;
    }

    /** 非严格 JSON 文本兜底：定位 skills_used/skills 数组原文，优先取对象 id 字段，否则取全部字符串字面量。 */
    private static List<String> extractLooseSkillIds(String text) {
        List<String> ids = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return ids;
        }
        Matcher arrayMatcher = SKILLS_USED_ARRAY_PATTERN.matcher(text);
        while (arrayMatcher.find()) {
            String arrayText = arrayMatcher.group(1);
            if (arrayText == null || arrayText.trim().isEmpty()) {
                continue;
            }
            Matcher idMatcher = SKILL_ID_FIELD_PATTERN.matcher(arrayText);
            while (idMatcher.find()) {
                ids.add(idMatcher.group(1).trim());
            }
            if (ids.isEmpty()) {
                Matcher plainMatcher = QUOTED_JSON_STRING_PATTERN.matcher(arrayText);
                while (plainMatcher.find()) {
                    ids.add(plainMatcher.group(1).trim());
                }
            }
        }
        return ids;
    }

    private static List<String> stringArray(Object value) {
        if (value == null) {
            return Collections.emptyList();
        }
        List<String> result = new ArrayList<>();
        if (value instanceof JSONArray) {
            for (Object item : (JSONArray) value) {
                if (item != null && !isBlank(String.valueOf(item))) {
                    result.add(String.valueOf(item).trim());
                }
            }
        } else if (value instanceof List) {
            for (Object item : (List<?>) value) {
                if (item != null && !isBlank(String.valueOf(item))) {
                    result.add(String.valueOf(item).trim());
                }
            }
        } else if (value instanceof String && !isBlank((String) value)) {
            for (String item : ((String) value).split("[,\\n]")) {
                if (!isBlank(item)) {
                    result.add(item.trim());
                }
            }
        }
        return result;
    }

    private static Boolean extractLooseNeedMoreInformation(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        String normalized = text.replace("\\\"", "\"");
        Matcher matcher = NEED_MORE_INFORMATION_BOOLEAN_PATTERN.matcher(normalized);
        if (!matcher.find()) {
            return null;
        }
        return "true".equalsIgnoreCase(matcher.group(1));
    }

    private static List<String> extractLooseRequestedMethods(String text) {
        if (text == null || text.isEmpty()) {
            return Collections.emptyList();
        }
        String normalized = text.replace("\\\"", "\"");
        Matcher matcher = REQUESTED_METHODS_ARRAY_PATTERN.matcher(normalized);
        if (!matcher.find()) {
            return Collections.emptyList();
        }
        String rawArray = matcher.group(1);
        List<String> methods = new ArrayList<>();
        Matcher itemMatcher = QUOTED_JSON_STRING_PATTERN.matcher(rawArray);
        while (itemMatcher.find()) {
            String method = unescapeJsonString(itemMatcher.group(1));
            if (!isBlank(method)) {
                methods.add(method);
            }
        }
        return methods.isEmpty() ? stringArray(rawArray) : methods;
    }

    private static List<String> uniqueStrings(List<String> values) {
        if (values == null || values.isEmpty()) {
            return Collections.emptyList();
        }
        return new ArrayList<>(new java.util.LinkedHashSet<>(values));
    }

    private static String unescapeJsonString(String value) {
        if (value == null) {
            return null;
        }
        return value
                .replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
                .trim();
    }

    private static String firstNonBlank(String a, String b) {
        if (!isBlank(a)) {
            return a.trim();
        }
        if (!isBlank(b)) {
            return b.trim();
        }
        return null;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static String blankToNull(String value) {
        return isBlank(value) ? null : value.trim();
    }

    public static final class ParsedAiAnswer {
        public final String cleanAnswer;
        public final String isVulnerable;
        public final String propagationPath;
        public final String coreRiskFile;
        public final String callStackDetails;
        public final String fixSuggestions;
        /** 利用方式（PoC 复现步骤）：仅「存在漏洞！」终局要求非空（与提示词 1.5 节契约一致） */
        public final String exploitationSteps;
        /** 可利用数据包：可直接重放的原始 HTTP/1.1 请求报文（{{host}} 占位）；仅 HTTP 入口确认漏洞有值 */
        public final String pocHttpRequest;
        public final String status;
        public final String method;
        public final boolean needMoreInformation;
        public final String informationRequestReason;
        public final List<String> requestedMethods;
        /** 模型自报命中的审计技能 ID（可选字段 skills_used/skills，宽松解析，可能为空） */
        public final List<String> skillsUsed;

        ParsedAiAnswer(String cleanAnswer, String isVulnerable, String propagationPath,
                       String coreRiskFile, String callStackDetails, String fixSuggestions,
                       String exploitationSteps, String pocHttpRequest,
                       String status, String method, boolean needMoreInformation,
                       String informationRequestReason, List<String> requestedMethods,
                       boolean strictJson, List<String> skillsUsed) {
            this.cleanAnswer = cleanAnswer;
            this.isVulnerable = isVulnerable;
            this.propagationPath = propagationPath;
            this.coreRiskFile = coreRiskFile;
            this.callStackDetails = callStackDetails;
            this.fixSuggestions = fixSuggestions;
            this.exploitationSteps = exploitationSteps;
            this.pocHttpRequest = pocHttpRequest;
            this.status = status;
            this.method = method;
            this.needMoreInformation = needMoreInformation;
            this.informationRequestReason = informationRequestReason;
            this.requestedMethods = requestedMethods != null
                    ? Collections.unmodifiableList(new ArrayList<>(requestedMethods))
                    : Collections.emptyList();
            this.strictJson = strictJson;
            this.skillsUsed = skillsUsed != null
                    ? Collections.unmodifiableList(new ArrayList<>(skillsUsed))
                    : Collections.emptyList();
        }

        public final boolean strictJson;

        static ParsedAiAnswer empty() {
            return new ParsedAiAnswer("", null, null, null, null, null, null, null, null, null,
                    false, null, Collections.emptyList(), false, Collections.emptyList());
        }

        public boolean isStrictJson() {
            return strictJson;
        }

        /**
         * 「存在漏洞！」终局但无可复现利用步骤（PoC 一致性门未过）：
         * 确认结论缺利用凭据——编排层应触发结构化补全重问；补全仍缺时落库守门降级复核。
         * 非漏洞/复核结论不受此门约束（契约只要求确认项带 PoC）。
         */
        public boolean isConfirmedWithoutExploitation() {
            return !strictJson
                    && ConclusionPolarity.POSITIVE == AiAuditAnswerParser.conclusionPolarity(isVulnerable)
                    && (exploitationSteps == null || exploitationSteps.trim().isEmpty());
        }

        public boolean needsMoreCode() {
            return needsMoreInformation() && !requestedMethods.isEmpty();
        }

        /**
         * 是否已给出是/否漏洞的终局判定（即使 status / need_more 字段不一致，也不应再补码或续轮）。
         */
        public boolean hasDefinitiveConclusion() {
            // 2026-10 终局解析统一:委托 parser 级权威极性判定(前缀白名单+混合极性拒绝)
            return AiAuditAnswerParser.conclusionPolarity(isVulnerable) != ConclusionPolarity.NONE;
        }
        public boolean needsMoreInformation() {
            // 已判定存在/不是漏洞时，禁止因错误的 need_more / processing 继续补码对话
            if (hasDefinitiveConclusion()) {
                return false;
            }
            if (needMoreInformation) {
                return true;
            }
            if (!"processing".equalsIgnoreCase(status)) {
                return false;
            }
            // 兼容旧输出：processing +「需要人工复核」表示还要代码，不是终局
            if (isNeedsReviewConclusion()) {
                return true;
            }
            return isUncertainConclusion()
                    || (method != null && !method.trim().isEmpty())
                    || !requestedMethods.isEmpty();
        }

        /** 分段审计：模型声明仍需更多上下文（可不带 method）。 */
        public boolean wantsContinue() {
            if (hasDefinitiveConclusion()) {
                return false;
            }
            return "processing".equalsIgnoreCase(status);
        }

        /**
         * 分段轮询：结论为「还不确定」时也应继续下一批（即使 status 误标为 success）。
         */
        public boolean isUncertainConclusion() {
            // 2026-10 硬化：中间态同样白名单前缀匹配（子串可被长文本夹带触发续轮）
            if (isVulnerable == null || isVulnerable.trim().isEmpty()) {
                return false;
            }
            String v = isVulnerable.trim().toLowerCase(java.util.Locale.ROOT);
            return startsWithAny(v, UNCERTAIN_PREFIXES)
                    && v.length() <= DEFINITE_VALUE_MAX_CHARS;
        }

        public boolean isNeedsReviewConclusion() {
            if (isVulnerable == null || isVulnerable.trim().isEmpty()) {
                return false;
            }
            String value = isVulnerable.trim().toLowerCase();
            for (String hint : REVIEW_CONCLUSION_HINTS) {
                if (hint != null && !hint.isEmpty() && value.contains(hint.toLowerCase())) {
                    return true;
                }
            }
            return false;
        }

        /**
         * 分段轮询是否应继续发送下一批：status=processing，或结论仍为「还不确定」。
         */
        public boolean shouldContinueSegmented() {
            if (hasDefinitiveConclusion()) {
                return false;
            }
            return wantsContinue() || isUncertainConclusion();
        }

        public boolean hasFinalConclusion() {
            if (isVulnerable == null || isVulnerable.trim().isEmpty()) {
                return false;
            }
            // 是/否漏洞：即使模型误标 status=processing，也视为终局，停止续轮
            if (hasDefinitiveConclusion()) {
                return true;
            }
            if ("processing".equalsIgnoreCase(status)) {
                return false;
            }
            // 「还不确定」不是最终结论，分段场景应继续轮询
            return !isUncertainConclusion();
        }

        /** 是否满足严格 JSON 合约，用于决定是否触发「结构化补全」重试。 */
        public boolean hasStructuredConclusion() {
            return strictJson;
        }
    }
}
