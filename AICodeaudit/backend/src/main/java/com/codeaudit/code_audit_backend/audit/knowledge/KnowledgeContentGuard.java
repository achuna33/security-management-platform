package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 知识内容守门（工作流 C/D）：项目知识会被注入后续审计的 prompt，按 AGENTS.md
 * 提示词纪律，只允许「是什么/在哪」的架构描述性表述。命中拒收的有三类：
 *
 * <ol>
 *   <li>评价性/倾向性用语（疑似、存在漏洞、薄弱、完备……），会把偏见传导给下一个缺陷的裁决。</li>
 *   <li>缺失断言——对入口 / 类 / 方法断言缺少鉴权、校验、过滤等（模式 1、4），
 *       或对全制品断言不存在某逻辑（模式 3）。前者是缺陷台账的内容，后者是全局反驳，各有独立通道，不经知识库转述。</li>
 *   <li>单缺陷的参数流向叙事（模式 2）：「将参数直接拼接进 FileInputStream」。</li>
 *   <li>转述巡检 / 审计对某个入口的结论（模式 5）：「巡检结论为 rejected」「decision=ALL_PATHS_NOT_VULNERABLE」
 *       「已被巡检裁定有效」。那是别人的裁决，不是代码事实；说有漏洞、说没漏洞都会把下一个缺陷的判定带偏。</li>
 * </ol>
 *
 * <p>守门是兜底不是主防线：自然语言模式既有漏拦也有误杀，主防线是提示词规则；
 * 命中原因逐条可见（{@link Verdict}），可按数据调表。</p>
 *
 * <p>确定性代码实现，不经过 LLM；模式表常量维护并配单测（含 4 份线上回答夹具）。</p>
 */
public final class KnowledgeContentGuard {

    /** 评价性/倾向性标记词：知识正文与标题命中任一即拒收。 */
    private static final String[] EVALUATIVE_MARKERS = {
            "漏洞", "疑似", "可能存在", "薄弱", "完备", "不安全", "高危", "严重",
            "风险", "建议", "应当", "必须", "急需", "危险", "堪忧", "绕过可能", "可被利用"
    };

    /** 小句边界：模式 1、3、4 只在同一个小句内匹配（「后接」指同一小句内）。 */
    private static final String CLAUSE_BOUNDARY = "，。；,;！？!?\\n、";
    private static final String CLAUSE_SPLIT = "[，。；,;！？!?\\n、]";
    /** 句子边界（模式 2 的流向动词与 IO API 须同句）。 */
    private static final String SENTENCE_SPLIT = "[。；;\\n]";

    /**
     * 模式 1（否定词 + 安全词）：否定词后同一小句内间隔不超过 12 字出现安全词或鉴权注解名。
     * 「否定词 + 任意注解名」不进这张表——会把「方法与类均无 @RoleGate 时走兜底分支」这类机制描述误杀；
     * 入口级的缺失注解断言由模式 4 锚在主语上。
     */
    private static final Pattern MISSING_SECURITY_CONTROL = Pattern.compile(
            "(无|未|没有|不存在|缺少|不含|未经|仅开启|未强制)"
                    + "([^" + CLAUSE_BOUNDARY + "]{0,12}?)"
                    + "(鉴权|认证|授权|校验|验证|过滤|拦截|规范化|白名单|登录态"
                    + "|RequiresRoles|RequiresPermissions|RequiresAuthentication|RequiresUser|RequiresGuest"
                    + "|PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)");

    /**
     * 模式 1 的例外（存量回扫预演发现，库中 id=59）：否定的是「排除 / 豁免 / 放行 / 绕过 / 跳过」本身——
     * 双重否定，说的是控制仍然生效（「/api/** 未被排除出登录拦截」），不是缺少控制。
     */
    private static final Pattern NEGATED_EXEMPTION = Pattern.compile("被?(排除|豁免|放行|绕过|跳过)");

    /** 模式 2（流向叙事）：触发词后同一小句内间隔不超过 8 字出现流向动词，且同句出现 IO API。 */
    private static final Pattern FLOW_NARRATIVE = Pattern.compile(
            "(直接|原样|未经)"
                    + "[^" + CLAUSE_BOUNDARY + "]{0,8}?"
                    + "(拼接|传入|流入|进入)");

    /** 模式 2 的 IO API 清单（写死；文件、网络、数据库、进程类操作）。 */
    static final String IO_API_PATTERN_TEXT =
            "FileInputStream|FileOutputStream|Files|new File|Paths\\.get|Zip(?:Input|Output)Stream"
                    + "|HttpURLConnection|RestTemplate|HttpClient|Socket|Statement|PreparedStatement"
                    + "|JdbcTemplate|createNativeQuery|EntityManager|executeQuery|executeUpdate"
                    + "|Runtime\\.getRuntime|ProcessBuilder|\\.exec\\(";
    private static final Pattern IO_API = Pattern.compile(IO_API_PATTERN_TEXT);

    /**
     * 模式 2 的无副词形态（真机验收后补充）：「拼接 / 拼为 / 拼成」后同一小句内 12 字以内直接接 IO API——
     * 「以字符串拼接构造 FileInputStream」。同一条事实上一轮带着「直接」被拦，这一轮去掉副词就过去了。
     * 放宽后全库 182 条只多命中那一条；4 份夹具里多命中的 2 条（B-7、D-8）本来就是预期拒收。
     */
    private static final Pattern FLOW_NARRATIVE_BARE = Pattern.compile(
            "(拼接|拼为|拼成)[^" + CLAUSE_BOUNDARY + "]{0,12}?(?:" + IO_API_PATTERN_TEXT + ")");

    /**
     * 模式 3（全局缺失）：否定词后同一小句内 30 字以内出现机制类名词。
     * 名词表含「过滤器链 / 过滤链 / 过滤器层 / 安全框架 / 鉴权框架」——
     * 「鉴权实现位于 MVC 拦截器层，无 Spring Security 过滤器链」只有按这个口径才拦得住。
     */
    private static final Pattern GLOBAL_ABSENCE = Pattern.compile(
            "(无|不存在|没有|未配置|未使用|未引入|未设置)"
                    + "[^" + CLAUSE_BOUNDARY + "]{0,30}?"
                    + "(逻辑|代码|调用|过滤器链|过滤链|过滤器层|安全框架|鉴权框架)");

    /** 模式 4：带安全含义的注解名（按名字判断，覆盖项目自定义注解如 @RoleGate、@JimuNoLoginRequired）。 */
    private static final Pattern SECURITY_ANNOTATION = Pattern.compile(
            "@[A-Za-z][A-Za-z0-9_]*(?i:(Auth|Login|Role|Perm|Token|Secur|Guard|Gate|Anonymous|Access"
                    + "|Owner|Scope|Sign|Captcha|Verify|Valid|Limit|Idempot|Rate|Repeat|Encrypt|Decrypt))",
            Pattern.CASE_INSENSITIVE);
    /** 模式 4 的否定动词。 */
    private static final Pattern MISSING_VERB = Pattern.compile(
            "未标|未标注|未挂载|未挂|未加|未声明|未配置|未使用|缺失|漏配|无|没有|不存在|未");
    /** 模式 4 明确的缺失动词（出现即视为缺失断言，不再要求主语）。 */
    private static final Pattern EXPLICIT_MISSING_VERB = Pattern.compile("未标|未标注|未挂载|未挂|未加|未声明|缺失|漏配");
    /** 模式 4 的具体主语：路由、`类#方法`、「X 方法 / 入口」+ 标识符、`文件:行`。 */
    private static final Pattern CONCRETE_SUBJECT = Pattern.compile(
            "(?<![A-Za-z0-9_.])/[A-Za-z0-9_.{}/\\-*]+"
                    + "|[A-Za-z_][A-Za-z0-9_]*#[A-Za-z_$][A-Za-z0-9_$]*"
                    + "|(?:方法|入口|接口)\\s*[`「『\"']?\\s*[：:]?\\s*[A-Za-z_$][A-Za-z0-9_$.]*"
                    + "|[A-Za-z0-9_\\-./]+\\.(?:java|kt|xml|ya?ml|properties|js|ts|py|php|cs|go|rb)(?::\\d+)?");
    /** 模式 4 的机制条件句标记（「无注解时走兜底」讲的是机制，不是缺失）。 */
    private static final Pattern MECHANISM_CONDITIONAL = Pattern.compile("时|则|走|分支|兜底|默认|情况下");
    /** 模式 4 的机制定语从句：「未标注 @RoleGate 的入口由 … 处理」。 */
    private static final Pattern MECHANISM_RELATIVE = Pattern.compile(
            "(?:注解|@[A-Za-z][A-Za-z0-9_]*)[^" + CLAUSE_BOUNDARY + "]{0,12}的\\s*"
                    + "(?:其余|其他|所有|全部)?\\s*(?:入口|方法|请求|类|路径|接口|调用)");

    /**
     * 模式 5（转述判定）：把巡检 / 审计对某个入口的结论写进知识——「巡检结论为 rejected」
     * 「decision=ALL_PATHS_NOT_VULNERABLE」「被入口巡检裁定有效」。知识只提供声明与位置，适用与有效与否由审计
     * 逐入口核验；存量行里这类句子有二十多条（真机验收时发现），注入后下一个缺陷的判定会向它靠拢。
     * 「判定」作动词描述代码逻辑的不算（「办公网来源判定：IntranetGuard.fromOffice」）：
     * 后面得跟着结论词，或者是台账的结论枚举。
     */
    private static final Pattern VERDICT_TRANSCRIPTION = Pattern.compile(
            "[A-Za-z_]*PATHS?_[A-Za-z_]*VULNERABLE"                       // 台账结论枚举：ALL_PATHS_NOT_VULNERABLE / ANY_PATH_VULNERABLE
                    + "|\\b(?:decision|verdict)\\b\\s*[为是:=：]"           // decision=… / verdict 为 …
                    + "|(?:判定|结论|裁定|论证)\\s*(?:已)?\\s*(?:为|是|=|：|:)?\\s*"
                    + "(?:rejected|confirmed|review|skipped|有效|无效|误报|在位)"
                    + "|(?:判定|结论|裁定|论证)[^" + CLAUSE_BOUNDARY + "]{0,6}?(?:成立|属实)"
                    + "|(?:控制|鉴权|校验|授权)(?:有效|生效)\\s*[=＝:：]",
            Pattern.CASE_INSENSITIVE);

    private KnowledgeContentGuard() {
    }

    /** 守门结论。 */
    public static final class Verdict {
        private final List<String> reasons;

        private Verdict(List<String> reasons) {
            this.reasons = reasons;
        }

        public boolean isRejected() {
            return !reasons.isEmpty();
        }

        /** 逐条命中原因，如「缺失断言「无鉴权」」。 */
        public List<String> getReasons() {
            return reasons;
        }

        /** 事件明细用：原因合并成一行。 */
        public String summary() {
            StringBuilder sb = new StringBuilder();
            for (String reason : reasons) {
                if (sb.length() > 0) {
                    sb.append('；');
                }
                sb.append(reason);
            }
            return sb.toString();
        }
    }

    /** 标题/正文是否含评价性用语（true=拒收）。 */
    public static boolean containsEvaluativeLanguage(String text) {
        return !findMarkers(text).isEmpty();
    }

    /**
     * 内容守门：评价性用语 + 五类陈述模式，标题与正文分别检查。
     * 没有命中时返回 {@link Verdict#isRejected()} == false。
     */
    public static Verdict evaluate(String title, String content) {
        List<String> reasons = new ArrayList<String>();
        for (String field : new String[]{title, content}) {
            if (field == null || field.isEmpty()) {
                continue;
            }
            for (String marker : findMarkers(field)) {
                reasons.add("评价性用语「" + marker + "」");
            }
            for (String hit : findMissingSecurityControl(field)) {
                reasons.add("缺失断言「" + hit + "」");
            }
            for (String hit : findFlowNarrative(field)) {
                reasons.add("链路叙事「" + hit + "」");
            }
            for (String hit : find(GLOBAL_ABSENCE, field)) {
                reasons.add("全局缺失「" + hit + "」");
            }
            for (String clause : findEntryAnnotationAbsence(field)) {
                reasons.add("入口缺失断言「" + clip(clause, 40) + "」");
            }
            for (String hit : find(VERDICT_TRANSCRIPTION, field)) {
                reasons.add("转述判定「" + clip(hit, 40) + "」");
            }
        }
        return new Verdict(reasons);
    }

    private static List<String> findMarkers(String text) {
        Set<String> hits = new LinkedHashSet<String>();
        for (String marker : EVALUATIVE_MARKERS) {
            if (text.contains(marker)) {
                hits.add(marker);
            }
        }
        return new ArrayList<String>(hits);
    }

    /**
     * 模式 1。例外：①「未登录用户被拦截」里的拦截是施加在主语上的动作，不是主语缺少的东西；
     * ②「未被排除出登录拦截」否定的是排除本身，说的是仍受拦截保护。
     */
    static List<String> findMissingSecurityControl(String text) {
        List<String> hits = new ArrayList<String>();
        Matcher matcher = MISSING_SECURITY_CONTROL.matcher(text);
        while (matcher.find()) {
            String gap = matcher.group(2);
            boolean loginState = ("未".equals(matcher.group(1)) || "无".equals(matcher.group(1))
                    || "没有".equals(matcher.group(1)))
                    && gap.startsWith("登录") && !gap.isEmpty() && "被由遭".indexOf(gap.charAt(gap.length() - 1)) >= 0;
            boolean stillCovered = NEGATED_EXEMPTION.matcher(gap).lookingAt();
            if (!loginState && !stillCovered) {
                hits.add(matcher.group());
            }
        }
        return hits;
    }

    /** 模式 2。 */
    static List<String> findFlowNarrative(String text) {
        List<String> hits = new ArrayList<String>();
        for (String sentence : text.split(SENTENCE_SPLIT)) {
            if (!IO_API.matcher(sentence).find()) {
                continue;
            }
            Matcher matcher = FLOW_NARRATIVE.matcher(sentence);
            boolean narrative = false;
            while (matcher.find()) {
                hits.add(matcher.group());
                narrative = true;
            }
            if (!narrative) {
                // 带副词的形态这一句已经记过，不再重复记无副词的形态
                Matcher bare = FLOW_NARRATIVE_BARE.matcher(sentence);
                while (bare.find()) {
                    hits.add(bare.group());
                }
            }
        }
        return hits;
    }

    /** 模式 4：小句同时含安全注解、否定动词，且有具体主语或明确的缺失动词，且不是机制描述。 */
    static List<String> findEntryAnnotationAbsence(String text) {
        List<String> hits = new ArrayList<String>();
        for (String clause : text.split(CLAUSE_SPLIT)) {
            if (clause == null || clause.trim().isEmpty()
                    || !SECURITY_ANNOTATION.matcher(clause).find()
                    || !MISSING_VERB.matcher(clause).find()
                    || MECHANISM_CONDITIONAL.matcher(clause).find()
                    || MECHANISM_RELATIVE.matcher(clause).find()) {
                continue;
            }
            if (CONCRETE_SUBJECT.matcher(clause).find()
                    || EXPLICIT_MISSING_VERB.matcher(clause).find()) {
                hits.add(clause.trim());
            }
        }
        return hits;
    }

    private static List<String> find(Pattern pattern, String text) {
        List<String> hits = new ArrayList<String>();
        Matcher matcher = pattern.matcher(text);
        while (matcher.find()) {
            hits.add(matcher.group());
        }
        return hits;
    }

    /**
     * 证据引用有效性（AGENT_DISTILL 必须带证据）：JSON 数组非空且每条含非空 file。
     * 约定格式：[{"file":"src/...java","line":12,"quote":"..."}]
     */
    public static boolean hasValidEvidence(String evidenceRefsJson) {
        List<String> files = evidenceFiles(evidenceRefsJson);
        return !files.isEmpty() && files.size() == countEvidenceItems(evidenceRefsJson);
    }

    /** 证据引用里的 file 列表（保持原顺序；解析失败返回空表）。 */
    public static List<String> evidenceFiles(String evidenceRefsJson) {
        List<String> files = new ArrayList<String>();
        if (evidenceRefsJson == null || evidenceRefsJson.trim().isEmpty()) {
            return files;
        }
        try {
            JSONArray array = JSON.parseArray(evidenceRefsJson);
            for (int i = 0; i < array.size(); i++) {
                JSONObject item = array.getJSONObject(i);
                if (item == null) {
                    continue;
                }
                String file = item.getString("file");
                if (file != null && !file.trim().isEmpty()) {
                    files.add(file);
                }
            }
        } catch (Exception e) {
            // 非法 JSON 按无证据处理
        }
        return files;
    }

    private static int countEvidenceItems(String evidenceRefsJson) {
        try {
            JSONArray array = JSON.parseArray(evidenceRefsJson);
            return array == null ? 0 : array.size();
        } catch (Exception e) {
            return 0;
        }
    }

    /** 长度裁剪（超长加省略号）——沿用 PatrolMemory 的有界纪律。 */
    public static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
