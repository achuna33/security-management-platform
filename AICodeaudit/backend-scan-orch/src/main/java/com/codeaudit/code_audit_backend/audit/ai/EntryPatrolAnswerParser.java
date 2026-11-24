package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 入口巡检答案解析器（TODO-191 PR-C）——控制存在性论证 schema 的严格解析，
 * 与 {@link AiAuditAnswerParser}（污点三段论 schema）并行不替换。
 *
 * <p>纪律对齐 AiAuditAnswerParser：顶层字段白名单、三值约束、终局结论前缀硬化
 * （「存在漏洞」吸收「漏洞」「是漏洞」等前缀变体；「需要人工复核」吸收「需人工复核」
 * 「人工复核」「不确定」）。解析失败返回 Parsed 未决态（verdict=空），由编排器按
 * CONCLUSION_UNPARSEABLE 计数，不猜测。</p>
 */
@Slf4j
public final class EntryPatrolAnswerParser {

    public static final String VERDICT_VULNERABLE = "存在漏洞";
    public static final String VERDICT_NOT_VULNERABLE = "不是漏洞";
    public static final String VERDICT_NEEDS_REVIEW = "需要人工复核";

    private static final Set<String> TRI_VALUES = new HashSet<String>(Arrays.asList("是", "否", "未知"));

    /** 巡检类目白名单（与行级检测器/台账类型同词表，保证跨流合并同词面）。
     *  KNOWN_CVE：项目级「已知漏洞指纹定位」pass 的兜底类目（情报命中但无细分类型时）。 */
    public static final Set<String> CATEGORY_WHITELIST = Collections.unmodifiableSet(new HashSet<String>(
            Arrays.asList("AUTH_BYPASS", "JWT_AUTH_BYPASS", "IDOR", "SENSITIVE_DATA_EXPOSURE",
                    "SESSION_FIXATION", "WEAK_PASSWORD", "BUSINESS_LOGIC", "INFORMATION_LEAK",
                    "KNOWN_CVE")));

    /** 鉴权证据层级枚举（schema 声明面；解析侧宽容收录并按白名单归一）。 */
    public static final List<String> AUTHZ_LAYERS = Collections.unmodifiableList(Arrays.asList(
            "METHOD_ANNOTATION", "CLASS_ANNOTATION", "INTERCEPTOR", "FILTER",
            "SERVLET_CONFIG", "GATEWAY_CONFIG", "FRAMEWORK_DEFAULT", "NOT_FOUND"));

    private EntryPatrolAnswerParser() {
    }

    public static final class Parsed {
        private String verdict = "";
        private String category = "";
        private String authzPresent = "";
        private List<String> layers = new ArrayList<String>();
        private String authzDetail = "";
        private String ownershipBinding = "";
        /**
         * TODO-230 / W6：对象绑定——被访问对象的归属是否逐对象与当前主体校验
         * （owner_checked / owner_missing / not_applicable）；老答案无该字段为空串。
         * 与 ownership_binding（身份是否由服务端会话派生）是两个事实。
         */
        private String objectBinding = "";
        private String clientTrustViolation = "";
        /** 控制有效性（四元组扩展）：控制存在但可伪造/空转（硬编码密钥、SPI 未注入恒放行、配置死代码）=否。 */
        private String controlEffective = "";
        private String riskEvidence = "";
        private String fixSuggestions = "";
        /** §9.2 缺陷构成（复合缺陷逐组件）；旧答案（标量 schema）无该字段为空列表。 */
        private List<DefectComponent> components = new ArrayList<DefectComponent>();
        /** §9.2 证据引用清单（类型化证据项）；旧答案无该字段为空列表。 */
        private List<EvidenceRef> evidenceRefs = new ArrayList<EvidenceRef>();
        private boolean parseFailed;
        /** TODO-228 / W4-1：输出被截断、经有限修复（补齐引号与花括号）才解析成功——字段可能不完整。 */
        private boolean truncated;

        public String getVerdict() { return verdict; }
        public String getCategory() { return category; }
        public String getAuthzPresent() { return authzPresent; }
        public List<String> getLayers() { return layers; }
        public String getAuthzDetail() { return authzDetail; }
        public String getOwnershipBinding() { return ownershipBinding; }
        public String getObjectBinding() { return objectBinding; }
        public String getClientTrustViolation() { return clientTrustViolation; }
        public String getControlEffective() { return controlEffective; }
        public String getRiskEvidence() { return riskEvidence; }
        public String getFixSuggestions() { return fixSuggestions; }
        public List<DefectComponent> getComponents() { return components; }
        public List<EvidenceRef> getEvidenceRefs() { return evidenceRefs; }
        public boolean isParseFailed() { return parseFailed; }
        public boolean isTruncated() { return truncated; }
    }

    /** 复合缺陷的单个缺陷组件：标题 + 代码定位 + 该缺陷如何构成风险。 */
    public static final class DefectComponent {
        private final String title;
        private final String codeRef;
        private final String why;
        /**
         * TODO-230 / W6：组件所在层级——control（鉴权控制面组件：拦截器/过滤器/令牌与签名工具/
         * 安全配置）或 entry（入口及其业务实现）；老答案未标注为空串（未知取值同样归空串）。
         */
        private final String layer;

        public DefectComponent(String title, String codeRef, String why) {
            this(title, codeRef, why, "");
        }

        public DefectComponent(String title, String codeRef, String why, String layer) {
            this.title = defaultString(title);
            this.codeRef = defaultString(codeRef);
            this.why = defaultString(why);
            String normalized = layer == null ? "" : layer.trim().toLowerCase(Locale.ROOT);
            this.layer = "control".equals(normalized) || "entry".equals(normalized) ? normalized : "";
        }

        public String getTitle() { return title; }
        public String getCodeRef() { return codeRef; }
        public String getWhy() { return why; }
        public String getLayer() { return layer; }
    }

    /** 类型化证据项（呈现设计 §9.2 evidenceItems 模型的巡检来源）。 */
    public static final class EvidenceRef {
        public static final Set<String> KINDS = Collections.unmodifiableSet(new HashSet<String>(
                Arrays.asList("code_ref", "config_ref", "contrast_ref", "call_chain", "http_packet",
                        "tool_trace", "intel_ref")));

        private final String kind;
        private final String ref;
        private final String quote;
        private final String note;

        public EvidenceRef(String kind, String ref, String quote, String note) {
            this.kind = normalizeKind(kind);
            this.ref = defaultString(ref);
            this.quote = defaultString(quote);
            this.note = defaultString(note);
        }

        public String getKind() { return kind; }
        public String getRef() { return ref; }
        public String getQuote() { return quote; }
        public String getNote() { return note; }

        private static String normalizeKind(String raw) {
            if (raw == null) {
                return "code_ref";
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
            return KINDS.contains(norm) ? norm : "code_ref";
        }
    }

    public static Parsed parse(String fullAnswer) {
        Parsed parsed = new Parsed();
        // TODO-228 / W4-1：先按最外层 '{' 提取——旧实现在首个 '{' 不平衡时会向内找到某个平衡的内层对象
        // （截断输出的 authz_evidence 等），把内层对象当结论解析得到空 verdict
        String json = extractOutermostJsonObject(fullAnswer);
        if (json == null) {
            // 输出被截断（长 risk_evidence / 证据引用撑爆输出上限）时花括号不平衡——有限修复：
            // 剥掉悬空的键、补齐未闭合的字符串与花括号；修复成功标记 truncated，由场景侧按证据不完整处理
            json = repairTruncatedJsonObject(fullAnswer);
            parsed.truncated = json != null;
        }
        if (json == null) {
            // 兼容旧口径：首个 '{' 是残缺碎片、真正的结论对象在其后
            json = extractJsonObject(fullAnswer);
        }
        if (json == null) {
            parsed.parseFailed = true;
            return parsed;
        }
        JSONObject root;
        try {
            root = JSON.parseObject(json);
        } catch (Exception e) {
            parsed.parseFailed = true;
            return parsed;
        }
        parsed.verdict = normalizeVerdict(root.getString("verdict"));
        parsed.category = normalizeCategory(root.getString("vuln_category")
                != null ? root.getString("vuln_category") : root.getString("category"));
        parsed.authzPresent = normalizeTri(root.getString("authz_present"));
        JSONObject authzEvidence = root.getJSONObject("authz_evidence");
        if (authzEvidence != null) {
            parsed.authzDetail = defaultString(authzEvidence.getString("detail"));
            JSONArray layers = authzEvidence.getJSONArray("layers");
            if (layers != null) {
                for (int i = 0; i < layers.size(); i++) {
                    String layer = normalizeLayer(layers.getString(i));
                    if (layer != null && !parsed.layers.contains(layer)) {
                        parsed.layers.add(layer);
                    }
                }
            }
        }
        parsed.ownershipBinding = normalizeTri(root.getString("ownership_binding"));
        parsed.objectBinding = normalizeObjectBinding(root.getString("object_binding"));
        parsed.clientTrustViolation = normalizeTri(root.getString("client_trust_violation"));
        parsed.controlEffective = normalizeTri(root.getString("control_effective"));
        parsed.riskEvidence = defaultString(root.getString("risk_evidence"));
        parsed.fixSuggestions = defaultString(root.getString("fix_suggestions"));
        parseComponents(parsed, root.getJSONArray("defect_components"));
        parseEvidenceRefs(parsed, root.getJSONArray("evidence_refs"));
        if (parsed.verdict.isEmpty()) {
            parsed.parseFailed = true;
        }
        return parsed;
    }

    /** 缺陷构成（§9.2）：数组逐项解析，非对象项宽容跳过（旧标量 schema 回退）。 */
    private static void parseComponents(Parsed parsed, JSONArray raw) {
        if (raw == null) {
            return;
        }
        for (int i = 0; i < raw.size() && parsed.components.size() < 8; i++) {
            Object element = raw.get(i);
            if (!(element instanceof JSONObject)) {
                continue;
            }
            JSONObject item = (JSONObject) element;
            String title = firstNonEmpty(item.getString("title"), item.getString("name"));
            String codeRef = firstNonEmpty(item.getString("code_ref"), item.getString("codeRef"),
                    item.getString("location"));
            String why = firstNonEmpty(item.getString("why"), item.getString("reason"));
            if (title != null || codeRef != null || why != null) {
                parsed.components.add(new DefectComponent(title, codeRef, why, item.getString("layer")));
            }
        }
    }

    /** 证据引用清单（§9.2）：类型归一到 EvidenceRef.KINDS，未知类型落 code_ref。 */
    private static void parseEvidenceRefs(Parsed parsed, JSONArray raw) {
        if (raw == null) {
            return;
        }
        for (int i = 0; i < raw.size() && parsed.evidenceRefs.size() < 12; i++) {
            Object element = raw.get(i);
            if (!(element instanceof JSONObject)) {
                continue;
            }
            JSONObject item = (JSONObject) element;
            String ref = firstNonEmpty(item.getString("ref"), item.getString("location"));
            String quote = firstNonEmpty(item.getString("quote"), item.getString("excerpt"));
            if (ref != null || quote != null) {
                parsed.evidenceRefs.add(new EvidenceRef(item.getString("kind"), ref, quote,
                        item.getString("note")));
            }
        }
    }

    private static String firstNonEmpty(String... values) {
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return null;
    }

    /** 提取首个平衡花括号 JSON 块（对 ```json 围栏与前后叙事宽容）。 */
    private static String extractJsonObject(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        int start = text.indexOf('{');
        while (start >= 0) {
            int depth = 0;
            boolean inString = false;
            for (int i = start; i < text.length(); i++) {
                char c = text.charAt(i);
                if (inString) {
                    if (c == '\\') {
                        i++;
                    } else if (c == '"') {
                        inString = false;
                    }
                    continue;
                }
                if (c == '"') {
                    inString = true;
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        return text.substring(start, i + 1);
                    }
                }
            }
            start = text.indexOf('{', start + 1);
        }
        return null;
    }

    /** 最外层 JSON 对象提取：只看首个 '{'；不平衡（输出被截断）返回 null，不向内层降级。 */
    static String extractOutermostJsonObject(String text) {
        if (text == null || text.trim().isEmpty() || text.indexOf('{') < 0) {
            return null;
        }
        int start = text.indexOf('{');
        int depth = 0;
        boolean inString = false;
        for (int i = start; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return text.substring(start, i + 1);
                }
            }
        }
        return null;
    }

    /** 悬空的尾部键 / 分隔符（`,"key"`、`,"key":`、尾逗号）——截断点落在键值对之间时剥掉。 */
    private static final java.util.regex.Pattern DANGLING_TAIL =
            java.util.regex.Pattern.compile("[,\\s]*\"(?:[^\"\\\\]|\\\\.)*\"\\s*:?\\s*$");

    /**
     * 截断修复（TODO-228 / W4-1）：取首 '{' 到文本末尾的片段，剥掉悬空的键与分隔符，补齐未闭合的
     * 字符串与花括号；补齐后仍不是合法 JSON 则返回 null（不猜测）。
     */
    static String repairTruncatedJsonObject(String text) {
        if (text == null || text.indexOf('{') < 0) {
            return null;
        }
        String fragment = text.substring(text.indexOf('{'));
        java.util.regex.Matcher dangling = DANGLING_TAIL.matcher(fragment);
        if (dangling.find()) {
            fragment = fragment.substring(0, dangling.start());
        }
        int depth = 0;
        boolean inString = false;
        StringBuilder sb = new StringBuilder(fragment);
        for (int i = 0; i < sb.length(); i++) {
            char c = sb.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
            }
        }
        if (inString) {
            sb.append('"');
        }
        for (int i = 0; i < depth && i < 64; i++) {
            sb.append('}');
        }
        try {
            JSON.parseObject(sb.toString());
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String normalizeVerdict(String raw) {
        if (raw == null) {
            return "";
        }
        String text = raw.trim();
        // 前缀硬化：复核/否定优先精确前缀，再判存在（「不是漏洞」不得被「漏洞」前缀吸收）
        if (text.startsWith(VERDICT_NEEDS_REVIEW) || text.startsWith("需人工复核")
                || text.startsWith("人工复核") || text.startsWith("不确定") || text.startsWith("待确认")) {
            return VERDICT_NEEDS_REVIEW;
        }
        if (text.startsWith(VERDICT_NOT_VULNERABLE) || text.startsWith("非漏洞")
                || text.startsWith("无漏洞") || text.startsWith("不存在")) {
            return VERDICT_NOT_VULNERABLE;
        }
        if (text.startsWith(VERDICT_VULNERABLE) || text.startsWith("漏洞")
                || text.startsWith("是漏洞") || text.startsWith("存在")) {
            return VERDICT_VULNERABLE;
        }
        return "";
    }

    private static String normalizeCategory(String raw) {
        if (raw == null) {
            return "";
        }
        String upper = raw.trim().toUpperCase(Locale.ROOT).replace(' ', '_').replace('-', '_');
        if (CATEGORY_WHITELIST.contains(upper)) {
            return upper;
        }
        // 常见中文类目词面 → 白名单归一
        if (upper.contains("IDOR") || raw.contains("越权") && raw.contains("水平")) {
            return "IDOR";
        }
        if (raw.contains("权限") || raw.contains("鉴权") || raw.contains("授权") || raw.contains("越权")) {
            return raw.contains("JWT") ? "JWT_AUTH_BYPASS" : "AUTH_BYPASS";
        }
        if (raw.contains("会话")) {
            return "SESSION_FIXATION";
        }
        if (raw.contains("口令") || raw.contains("密码")) {
            return "WEAK_PASSWORD";
        }
        if (raw.contains("敏感") || raw.contains("泄露") && raw.contains("数据")) {
            return "SENSITIVE_DATA_EXPOSURE";
        }
        if (raw.contains("逻辑")) {
            return "BUSINESS_LOGIC";
        }
        if (raw.contains("信息泄露") || raw.contains("回显")) {
            return "INFORMATION_LEAK";
        }
        return "AUTH_BYPASS";
    }

    /** object_binding 取值归一（大小写与连字符宽容；未知/缺省为空串——守门回退 ownership_binding）。 */
    private static String normalizeObjectBinding(String raw) {
        if (raw == null) {
            return "";
        }
        String text = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
        if ("owner_checked".equals(text) || "owner_missing".equals(text) || "not_applicable".equals(text)) {
            return text;
        }
        return "";
    }

    private static String normalizeTri(String raw) {
        if (raw == null) {
            return "";
        }
        String text = raw.trim();
        if (TRI_VALUES.contains(text)) {
            return text;
        }
        if (text.startsWith("是") || text.toLowerCase(Locale.ROOT).startsWith("yes")
                || text.toLowerCase(Locale.ROOT).startsWith("true")) {
            return "是";
        }
        if (text.startsWith("否") || text.startsWith("无") || text.startsWith("没有") || text.startsWith("未")
                || text.toLowerCase(Locale.ROOT).startsWith("no")
                || text.toLowerCase(Locale.ROOT).startsWith("false")) {
            return "否";
        }
        return "未知";
    }

    private static String normalizeLayer(String raw) {
        if (raw == null) {
            return null;
        }
        String upper = raw.trim().toUpperCase(Locale.ROOT).replace(' ', '_').replace('-', '_');
        if (AUTHZ_LAYERS.contains(upper)) {
            return upper;
        }
        // 宽容词面归一
        if (upper.contains("ANNOTATION") || raw.contains("注解")) {
            return upper.contains("CLASS") || raw.contains("类") ? "CLASS_ANNOTATION" : "METHOD_ANNOTATION";
        }
        if (upper.contains("INTERCEPTOR") || raw.contains("拦截器")) {
            return "INTERCEPTOR";
        }
        if (upper.contains("FILTER") || raw.contains("过滤器")) {
            return "FILTER";
        }
        if (upper.contains("SERVLET") || raw.contains("配置文件")) {
            return "SERVLET_CONFIG";
        }
        if (upper.contains("GATEWAY") || raw.contains("网关")) {
            return "GATEWAY_CONFIG";
        }
        if (upper.contains("FRAMEWORK") || raw.contains("框架默认")) {
            return "FRAMEWORK_DEFAULT";
        }
        if (upper.contains("NOT") || raw.contains("未发现") || raw.contains("未找到")) {
            return "NOT_FOUND";
        }
        return null;
    }

    private static String defaultString(String value) {
        return value != null ? value : "";
    }
}
