package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 深审（两段式第二段）答案解析器——鉴权 fail-open 根因级 schema 的严格解析，
 * 与 {@link EntryPatrolAnswerParser}（控制存在性论证 schema）接力：巡逻产出组件级
 * confirmed/review，深审产出可触发的根因（trigger_params/bypass_path/poc_request）。
 *
 * <p>纪律对齐 EntryPatrolAnswerParser：首个平衡花括号提取、verdict 前缀硬化
 * （中文词面吸收到三值枚举）、解析失败返回未决态（verdict=空），由编排器按
 * DEEP_CONCLUSION_UNPARSEABLE 处理，不猜测。</p>
 */
@Slf4j
public final class DeepAuditAnswerParser {

    public static final String VERDICT_BYPASS_CONFIRMED = "BYPASS_CONFIRMED";
    public static final String VERDICT_NOT_BYPASSABLE = "NOT_BYPASSABLE";
    public static final String VERDICT_NEEDS_REVIEW = "NEEDS_REVIEW";

    /** 触发参数来源白名单（schema 声明面；解析侧宽容归一）。 */
    public static final Set<String> PARAM_SOURCES = new HashSet<String>(
            Arrays.asList("query", "header", "body", "path", "cookie"));

    private DeepAuditAnswerParser() {
    }

    public static final class Parsed {
        private String verdict = "";
        private String rootCause = "";
        private List<TriggerParam> triggerParams = new ArrayList<TriggerParam>();
        private List<BypassStep> bypassPath = new ArrayList<BypassStep>();
        private String pocRequest = "";
        /** 部署条件型绕过：无需构造任何参数、裸请求即达（此时 trigger_params 允许为空）。 */
        private boolean zeroCredential;
        private List<EntryPatrolAnswerParser.EvidenceRef> evidenceRefs =
                new ArrayList<EntryPatrolAnswerParser.EvidenceRef>();
        private String fixSuggestions = "";
        private boolean parseFailed;

        public String getVerdict() { return verdict; }
        public String getRootCause() { return rootCause; }
        public List<TriggerParam> getTriggerParams() { return triggerParams; }
        public List<BypassStep> getBypassPath() { return bypassPath; }
        public String getPocRequest() { return pocRequest; }
        public boolean isZeroCredential() { return zeroCredential; }
        public List<EntryPatrolAnswerParser.EvidenceRef> getEvidenceRefs() { return evidenceRefs; }
        public String getFixSuggestions() { return fixSuggestions; }
        public boolean isParseFailed() { return parseFailed; }
    }

    /** 绕过触发参数：名字 + 来源 + 构造方法（如 base64("aaa||bbb")）。 */
    public static final class TriggerParam {
        private final String name;
        private final String source;
        private final String construction;

        public TriggerParam(String name, String source, String construction) {
            this.name = orEmpty(name);
            this.source = normalizeSource(source);
            this.construction = orEmpty(construction);
        }

        public String getName() { return name; }
        public String getSource() { return source; }
        public String getConstruction() { return construction; }

        private static String normalizeSource(String raw) {
            if (raw == null) {
                return "";
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
            if (norm.isEmpty()) {
                return "";
            }
            if (norm.contains("query") || norm.contains("param") || norm.contains("url") || norm.contains("get")) {
                return "query";
            }
            if (norm.contains("header") || norm.contains("head")) {
                return "header";
            }
            if (norm.contains("body") || norm.contains("post") || norm.contains("json")) {
                return "body";
            }
            if (norm.contains("path")) {
                return "path";
            }
            if (norm.contains("cookie")) {
                return "cookie";
            }
            return norm;
        }
    }

    /** 绕过路径单步：代码定位 + 该步行为（放行/落空/吞异常…）。 */
    public static final class BypassStep {
        private final String codeRef;
        private final String behavior;

        public BypassStep(String codeRef, String behavior) {
            this.codeRef = orEmpty(codeRef);
            this.behavior = orEmpty(behavior);
        }

        public String getCodeRef() { return codeRef; }
        public String getBehavior() { return behavior; }
    }

    public static Parsed parse(String fullAnswer) {
        Parsed parsed = new Parsed();
        String json = extractJsonObject(fullAnswer);
        if (json == null) {
            json = repairTruncatedJson(fullAnswer);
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
        parsed.rootCause = orEmpty(root.getString("root_cause"));
        parseTriggerParams(parsed, root.getJSONArray("trigger_params"));
        parseBypassPath(parsed, root.getJSONArray("bypass_path"));
        parsed.pocRequest = orEmpty(root.getString("poc_request"));
        parsed.zeroCredential = normalizeBool(root.get("zero_credential"));
        parseEvidenceRefs(parsed, root.getJSONArray("evidence_refs"));
        parsed.fixSuggestions = orEmpty(root.getString("fix_suggestions"));
        if (parsed.verdict.isEmpty()) {
            parsed.parseFailed = true;
        }
        return parsed;
    }

    private static void parseTriggerParams(Parsed parsed, JSONArray raw) {
        if (raw == null) {
            return;
        }
        for (int i = 0; i < raw.size() && parsed.triggerParams.size() < 8; i++) {
            Object element = raw.get(i);
            if (!(element instanceof JSONObject)) {
                continue;
            }
            JSONObject item = (JSONObject) element;
            String name = firstNonEmpty(item.getString("name"), item.getString("param"));
            String construction = firstNonEmpty(item.getString("construction"), item.getString("construct"));
            if (name != null || construction != null) {
                parsed.triggerParams.add(new TriggerParam(name, item.getString("source"), construction));
            }
        }
    }

    private static void parseBypassPath(Parsed parsed, JSONArray raw) {
        if (raw == null) {
            return;
        }
        for (int i = 0; i < raw.size() && parsed.bypassPath.size() < 10; i++) {
            Object element = raw.get(i);
            if (!(element instanceof JSONObject)) {
                continue;
            }
            JSONObject item = (JSONObject) element;
            String codeRef = firstNonEmpty(item.getString("code_ref"), item.getString("ref"),
                    item.getString("location"));
            String behavior = firstNonEmpty(item.getString("behavior"), item.getString("why"));
            if (codeRef != null || behavior != null) {
                parsed.bypassPath.add(new BypassStep(codeRef, behavior));
            }
        }
    }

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
                parsed.evidenceRefs.add(new EntryPatrolAnswerParser.EvidenceRef(
                        item.getString("kind"), ref, quote, item.getString("note")));
            }
        }
    }

    /**
     * 截断修复：长答案（含 poc_request http 文本）可能在中途被截断导致花括号不平衡——
     * 取首 '{' 到末 '}' 的片段并尝试补齐闭合；仍不成立返回 null（不猜测）。
     */
    private static String repairTruncatedJson(String text) {
        if (text == null) {
            return null;
        }
        int start = text.indexOf('{');
        int end = text.lastIndexOf('}');
        if (start < 0) {
            return null;
        }
        String fragment = end > start ? text.substring(start, end + 1) : text.substring(start);
        // 统计不平衡的深度，补齐闭合括号（字符串内花括号已由引号保护逻辑近似忽略——
        // 此处仅修复截断场景，JSON.parseObject 仍是最终裁判）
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
        // 移除尾部可能残缺的 "key": 或 "key": val 片段（以最后一个完整值结尾）
        for (int i = 0; i < depth && sb.length() > 0; i++) {
            sb.append('}');
        }
        String candidate = sb.toString();
        try {
            JSON.parseObject(candidate);
            return candidate;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 前缀硬化：先复核/否定精确前缀，再判确认——「不可绕过」不得被「绕过」吸收。
     * 中文词面（可绕过/确认绕过/不可绕过/无法绕过/需要人工复核…）全部归一到三值枚举。
     */
    private static String normalizeVerdict(String raw) {
        if (raw == null) {
            return "";
        }
        String text = raw.trim();
        String upper = text.toUpperCase(Locale.ROOT).replace(' ', '_').replace('-', '_');
        if (upper.startsWith(VERDICT_NEEDS_REVIEW) || text.startsWith("需要人工复核")
                || text.startsWith("需要复核") || text.startsWith("需人工复核")
                || text.startsWith("需复核") || text.startsWith("人工复核")
                || text.startsWith("不确定") || text.startsWith("待确认")) {
            return VERDICT_NEEDS_REVIEW;
        }
        if (upper.startsWith(VERDICT_NOT_BYPASSABLE) || text.startsWith("不可绕过")
                || text.startsWith("无法绕过") || text.startsWith("不可利用")
                || text.startsWith("不构成") || text.startsWith("否")) {
            return VERDICT_NOT_BYPASSABLE;
        }
        if (upper.startsWith(VERDICT_BYPASS_CONFIRMED) || upper.startsWith("BYPASS")
                || text.startsWith("可绕过") || text.startsWith("确认绕过")
                || text.startsWith("存在绕过") || text.startsWith("是")) {
            return VERDICT_BYPASS_CONFIRMED;
        }
        return "";
    }

    /** zero_credential 归一：true/是/yes（缺省与任意其他值均按 false，不猜测）。 */
    private static boolean normalizeBool(Object raw) {
        if (raw == null) {
            return false;
        }
        if (raw instanceof Boolean) {
            return (Boolean) raw;
        }
        String text = String.valueOf(raw).trim().toLowerCase(Locale.ROOT);
        return "true".equals(text) || "是".equals(text) || "yes".equals(text) || "1".equals(text);
    }

    private static String firstNonEmpty(String... values) {
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return null;
    }

    /** 提取首个平衡花括号 JSON 块（对 ```json 围栏与前后叙事宽容）——与巡逻解析器同实现。 */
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

    private static String orEmpty(String value) {
        return value != null ? value : "";
    }
}
