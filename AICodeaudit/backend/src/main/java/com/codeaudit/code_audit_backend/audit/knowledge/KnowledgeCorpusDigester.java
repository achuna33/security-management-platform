package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.crossdefect.CrossDefectContextPrompts;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * 项目知识蒸馏语料（两条轨道，合计预算 {@code corpus-budget-chars} 字符，巡检轨道保底 60%）。
 *
 * <p>不再解析 {@code vulnerabilities.ai_audit_result} 聚合信封——它只是元数据头，实质内容在路径表里。</p>
 *
 * <ul>
 *   <li><b>轨道 A（巡检）</b>：控制范式项目的主要来源。最近一次成功巡检任务的结果行，带类名、行号、
 *       {@code authz_detail} 与证据 {@code ref}。各路由前缀轮流取，同一前缀内各种判定混合，直到预算用尽。</li>
 *   <li><b>轨道 B（缺陷）</b>：路径表里有结果的已审缺陷。派生行只存桩，完整论证在代表路径上；
 *       同组只在首行写摘要。论证按字段白名单取，带字段配额。</li>
 * </ul>
 *
 * <p>纯函数式构建：取数由调用方完成，本类只负责筛选、排版与预算。</p>
 */
public class KnowledgeCorpusDigester {

    public static final int DEFAULT_BUDGET_CHARS = 30000;
    /** 巡检轨道保底占比（两轨都有内容时，缺陷轨道最多占 1 - 该值）。 */
    static final double TRACK_A_MIN_SHARE = 0.6;
    /** 缺陷行压缩到的最短长度（先压缩单行摘要，再减少行数）。 */
    private static final int TRACK_B_ROW_MIN_CHARS = 200;
    private static final int TRACK_B_ROW_COMPRESS_STEP = 100;

    static final int AUTHZ_DETAIL_MAX = 240;
    static final int MAX_REFS_PER_ROW = 6;
    static final int ROW_B_MAX = 600;
    static final int FIELD_CAP = 180;
    static final int MAX_CHAIN_CLASSES = 8;

    /** 论证正文的字段白名单（按此顺序取）。{@code call_stack_details} 是 JSON 数组，不进正文。 */
    private static final String[] DIGEST_FIELDS = {
            "taint_source_evidence", "sanitizer_evidence", "reaches_sink_evidence",
            "propagation_path", "core_risk_file"
    };
    private static final Map<String, String> FIELD_LABELS = new LinkedHashMap<String, String>();

    static {
        FIELD_LABELS.put("review_reason", "review_reason");
        FIELD_LABELS.put("taint_source_evidence", "taint_source");
        FIELD_LABELS.put("sanitizer_evidence", "sanitizer");
        FIELD_LABELS.put("reaches_sink_evidence", "reaches_sink");
        FIELD_LABELS.put("propagation_path", "propagation");
        FIELD_LABELS.put("core_risk_file", "core_risk_file");
    }

    /** 链上类里排除的平台类：制品里定位不到，还会占掉名额。 */
    private static final String[] PLATFORM_CLASS_PREFIXES = {
            "java.", "javax.", "jakarta.", "sun.", "kotlin.", "scala.", "com.sun."
    };

    private static final Pattern WHITESPACE = Pattern.compile("[ \\t\\n\\x0B\\f\\r]+");
    private static final Pattern CHAIN_SPLIT = Pattern.compile("→|\\||;|；|\\s+/\\s+");
    private static final Pattern TOOL_TRACE_PREFIX = Pattern.compile(
            "^(run_sast_rules|search_security_config|grep|finding|SAST|call_|tool_)", Pattern.CASE_INSENSITIVE);
    private static final Pattern CJK = Pattern.compile("[\\u4e00-\\u9fff]");
    /** 文件形态：路径或文件名 + 小写扩展名（大写开头的「扩展名」多半是类全限定名的一段，如 Spring.Security）。 */
    private static final Pattern FILE_PATH =
            Pattern.compile("[A-Za-z0-9_./@\\-]+\\.[a-z][a-z0-9]{0,9}");

    /** 提示词规则 1（证据引用纪律）。 */
    public static final String PROMPT_RULE_1 =
            "1. 每条事实必须给出证据引用；file 填清单中给出的类全限定名或源文件路径，原样照抄，不得改写或编造；"
                    + "line 填清单给出的行号，清单未给出时填 0。";
    /** 提示词规则 5（只写项目结构，不写单缺陷流向，不写全局断言）。 */
    public static final String PROMPT_RULE_5 =
            "5. 事实只描述项目结构——入口与注解、鉴权与身份组件的位置、安全相关取值的来源、构建产物与依赖范围；"
                    + "单个缺陷的参数流向与校验情况不写入事实；「制品内不存在某机制」这类全局断言也不写入事实。";
    /**
     * 提示词规则 6（与已沉淀知识对照，同一件事不另起一条）。只在项目已有蒸馏知识时出现：
     * 每批审计结束都会再蒸馏一次，不对照的话同一件事每轮换个标题多出一条，把更早的知识挤出注入窗口。
     */
    public static final String PROMPT_RULE_6 =
            "6. 「已沉淀知识」是本项目此前蒸馏入库的事实。逐条对照：本轮事实与其中某一条讲的是同一件事"
                    + "（同一个对象、同一个位置）时，在该条上加 updateOf 填那一条的 id，内容以本轮证据为准，"
                    + "不要为同一件事另起新标题；确实不在其中的才不带 updateOf。";
    /** 提示词里最多带多少条已沉淀知识（最新在前）、每条正文截到多少字。 */
    static final int EXISTING_KNOWLEDGE_MAX_ROWS = 30;
    static final int EXISTING_KNOWLEDGE_CONTENT_CHARS = 120;
    private static final String PROMPT_ROLE =
            "你是项目知识蒸馏器。以下是同一项目的缺陷审计判定与入口巡检论证清单。"
                    + "请从中提取可跨缺陷复用的「项目架构事实」——鉴权发生在哪一层哪个类、"
                    + "会话身份如何取得、金额/角色等安全值由服务端哪里派生、入口与方法上声明了哪些鉴权注解。"
                    + "这些事实将作为背景注入该项目后续的缺陷审计，帮助快速定位，不参与裁决。";
    private static final String PROMPT_RULE_2 =
            "2. 只描述「是什么/在哪里/如何实现」；禁止任何评价性表述（如：存在漏洞、疑似、"
                    + "薄弱、完备、不安全、风险高）——评价与结论属于缺陷台账，不属于知识；"
                    + "也不要转述清单里的判定（如：判定为 rejected / confirmed、decision、巡检结论、控制已被论证有效），"
                    + "那是对单个入口的裁决，同样不属于知识。";
    private static final String PROMPT_RULE_3 = "3. 只输出一个 JSON 对象（无 markdown 围栏、无多余文字）：";
    private static final String PROMPT_SCHEMA =
            "{\"facts\":[{\"kind\":\"ARCH_FACT|PATTERN_OBSERVATION\",\"title\":\"简短标题\","
                    + "\"content\":\"事实描述\",\"evidence\":[{\"file\":\"路径\",\"line\":行号,"
                    + "\"quote\":\"引文(≤80字)\"}],\"confidence\":0.0}]}";
    /** 项目已有蒸馏知识时的输出格式：多一个 updateOf（规则 6）。 */
    private static final String PROMPT_SCHEMA_WITH_UPDATE =
            "{\"facts\":[{\"kind\":\"ARCH_FACT|PATTERN_OBSERVATION\",\"title\":\"简短标题\","
                    + "\"content\":\"事实描述\",\"evidence\":[{\"file\":\"路径\",\"line\":行号,"
                    + "\"quote\":\"引文(≤80字)\"}],\"confidence\":0.0,"
                    + "\"updateOf\":\"是「已沉淀知识」某一条的再表述时填它的 id；新事实不带\"}]}";
    private static final String PROMPT_RULE_4 =
            "4. facts 最多 10 条，只收多个缺陷可共用的项目级事实；没有可提取的输出 {\"facts\":[]}。";

    private final int budgetChars;

    public KnowledgeCorpusDigester(int budgetChars) {
        this.budgetChars = budgetChars > 0 ? budgetChars : DEFAULT_BUDGET_CHARS;
    }

    public int getBudgetChars() {
        return budgetChars;
    }

    /** 一次蒸馏的语料。 */
    public static final class Corpus {
        private final List<String> trackALines;
        private final List<String> trackBLines;
        private final int trackARowsUsed;
        private final int trackBRowsUsed;
        private final int patrolRowsTotal;
        private final int patrolRowsFilteredOut;
        private final int trackBDefects;
        private final int dedupRows;
        private final int representativeMissing;
        private final String signature;

        Corpus(List<String> trackALines, List<String> trackBLines, int trackARowsUsed, int trackBRowsUsed,
               int patrolRowsTotal, int patrolRowsFilteredOut, int trackBDefects, int dedupRows,
               int representativeMissing, String signature) {
            this.trackALines = trackALines;
            this.trackBLines = trackBLines;
            this.trackARowsUsed = trackARowsUsed;
            this.trackBRowsUsed = trackBRowsUsed;
            this.patrolRowsTotal = patrolRowsTotal;
            this.patrolRowsFilteredOut = patrolRowsFilteredOut;
            this.trackBDefects = trackBDefects;
            this.dedupRows = dedupRows;
            this.representativeMissing = representativeMissing;
            this.signature = signature;
        }

        public boolean isEmpty() {
            return trackALines.isEmpty() && trackBLines.isEmpty();
        }

        public List<String> getTrackALines() {
            return trackALines;
        }

        public List<String> getTrackBLines() {
            return trackBLines;
        }

        /** 进入提示词的巡检行数。 */
        public int getTrackARowsUsed() {
            return trackARowsUsed;
        }

        /** 进入提示词的缺陷行数。 */
        public int getTrackBRowsUsed() {
            return trackBRowsUsed;
        }

        /** 过滤前的巡检行数（最近一次成功任务）。 */
        public int getPatrolRowsTotal() {
            return patrolRowsTotal;
        }

        public int getPatrolRowsFilteredOut() {
            return patrolRowsFilteredOut;
        }

        /** 有路径结果、参与排版的缺陷数（去重与裁剪之前）。 */
        public int getTrackBDefects() {
            return trackBDefects;
        }

        /** 写「同组，论证见 #N」的行数。 */
        public int getDedupRows() {
            return dedupRows;
        }

        /** 代表路径按 ID 补取后仍缺失的行数。 */
        public int getRepresentativeMissing() {
            return representativeMissing;
        }

        /** 语料签名：同一签名表示语料没有变化，重复触发可以直接跳过。 */
        public String getSignature() {
            return signature;
        }

        public int getTrackAChars() {
            return charsOf(trackALines);
        }

        public int getTrackBChars() {
            return charsOf(trackBLines);
        }
    }

    /** 排版前的缺陷行。 */
    static final class TrackBRow {
        final VulnerabilityDTO defect;
        final String line;
        final String groupKey;
        final boolean dedup;
        final boolean representativeFound;
        final List<String> pathStamps;

        TrackBRow(VulnerabilityDTO defect, String line, String groupKey, boolean dedup,
                  boolean representativeFound, List<String> pathStamps) {
            this.defect = defect;
            this.line = line;
            this.groupKey = groupKey;
            this.dedup = dedup;
            this.representativeFound = representativeFound;
            this.pathStamps = pathStamps;
        }
    }

    /**
     * 构建语料。
     *
     * @param patrolRows       最近一次成功巡检任务的结果行（未过滤）
     * @param audited           最近 50 条带结论的缺陷（新的在前）
     * @param activePaths       这些缺陷在路径表里 active 的行（保持仓库顺序）
     * @param pathById          路径行索引：含 {@code activePaths} 与按 ID 补取的代表路径
     */
    public Corpus build(List<EntryPatrolResult> patrolRows, List<VulnerabilityDTO> audited,
                        List<VulnerabilityAuditPath> activePaths, Map<Long, VulnerabilityAuditPath> pathById) {
        List<EntryPatrolResult> safePatrol = patrolRows != null ? patrolRows : Collections.<EntryPatrolResult>emptyList();
        List<TrackBRow> trackB = buildTrackB(
                audited != null ? audited : Collections.<VulnerabilityDTO>emptyList(),
                activePaths != null ? activePaths : Collections.<VulnerabilityAuditPath>emptyList(),
                pathById != null ? pathById : Collections.<Long, VulnerabilityAuditPath>emptyMap());
        List<TrackARow> trackA = prepareTrackA(safePatrol);

        // 预算：两轨都有内容时缺陷轨道最多占 40%；巡检轨道用不完的额度顺延给缺陷轨道
        List<String> linesB = new ArrayList<String>();
        for (TrackBRow row : trackB) {
            linesB.add(row.line);
        }
        List<TrackARow> pickedA = Collections.emptyList();
        if (!trackA.isEmpty()) {
            // 两轨都有内容：缺陷轨道最多占 40%，保住巡检轨道的 60%
            int capB = (int) Math.floor(budgetChars * (1 - TRACK_A_MIN_SHARE));
            boolean capped = charsOf(linesB) > capB;
            if (capped) {
                linesB = fitTrackB(trackB, capB);
            }
            TrackASelection selection = selectTrackA(trackA, budgetChars - charsOf(linesB));
            pickedA = selection.picked;
            // 巡检轨道用不完的额度顺延给缺陷轨道
            int leftover = budgetChars - charsOf(linesB) - selection.chars;
            if (capped && leftover > 0) {
                linesB = fitTrackB(trackB, Math.min(budgetChars, capB + leftover));
            }
        } else if (charsOf(linesB) > budgetChars) {
            linesB = fitTrackB(trackB, budgetChars);
        }
        List<String> linesA = new ArrayList<String>();
        for (TrackARow row : pickedA) {
            linesA.add(row.text);
        }

        int dedup = 0;
        int repMissing = 0;
        for (TrackBRow row : trackB) {
            if (row.dedup) {
                dedup++;
            } else if (!row.representativeFound) {
                repMissing++;
            }
        }
        return new Corpus(linesA, linesB, linesA.size(), linesB.size(), safePatrol.size(),
                safePatrol.size() - trackA.size(), trackB.size(), dedup, repMissing,
                signature(trackA, trackB));
    }

    /** 蒸馏提示词：规则 + 项目 ID + 两轨清单（缺陷判定在前，巡检论证在后）。 */
    public String buildPrompt(Long projectId, Corpus corpus) {
        return buildPrompt(projectId, corpus, Collections.<ProjectKnowledge>emptyList());
    }

    /**
     * 同上，并带上该项目的已沉淀知识（只取蒸馏来源、最新在前、至多 {@link #EXISTING_KNOWLEDGE_MAX_ROWS} 条），
     * 让模型把「同一件事的再表述」指回原条目（规则 6）。没有已沉淀知识时提示词与不带清单时完全一致。
     */
    public String buildPrompt(Long projectId, Corpus corpus, List<ProjectKnowledge> existingKnowledge) {
        List<ProjectKnowledge> existing = new ArrayList<ProjectKnowledge>();
        for (ProjectKnowledge knowledge : existingKnowledge) {
            if (existing.size() >= EXISTING_KNOWLEDGE_MAX_ROWS) {
                break;
            }
            if (knowledge != null && knowledge.getId() != null
                    && knowledge.getOrigin() == ProjectKnowledge.Origin.AGENT_DISTILL
                    && StringUtils.hasText(knowledge.getTitle())) {
                existing.add(knowledge);
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append(PROMPT_ROLE).append('\n');
        sb.append("硬纪律：\n");
        sb.append(PROMPT_RULE_1).append('\n');
        sb.append(PROMPT_RULE_2).append('\n');
        sb.append(PROMPT_RULE_3).append('\n');
        sb.append(existing.isEmpty() ? PROMPT_SCHEMA : PROMPT_SCHEMA_WITH_UPDATE).append('\n');
        sb.append(PROMPT_RULE_4).append('\n');
        sb.append(PROMPT_RULE_5).append('\n');
        if (!existing.isEmpty()) {
            sb.append(PROMPT_RULE_6).append('\n');
        }
        sb.append("\n项目 ID：").append(projectId);
        if (!existing.isEmpty()) {
            sb.append("\n\n—— 已沉淀知识（").append(existing.size()).append(" 条）——\n");
            for (ProjectKnowledge knowledge : existing) {
                String content = StringUtils.hasText(knowledge.getContent())
                        ? knowledge.getContent().trim() : "";
                sb.append("- #").append(knowledge.getId()).append(' ').append(knowledge.getTitle().trim())
                        .append('：')
                        .append(KnowledgeContentGuard.clip(content, EXISTING_KNOWLEDGE_CONTENT_CHARS))
                        .append('\n');
            }
        }
        if (!corpus.trackBLines.isEmpty()) {
            sb.append("\n\n—— 缺陷审计判定（").append(corpus.trackBLines.size()).append(" 条）——\n");
            sb.append(String.join("\n", corpus.trackBLines));
        }
        if (!corpus.trackALines.isEmpty()) {
            sb.append("\n\n—— 入口巡检论证（").append(corpus.trackALines.size()).append(" 行）——\n");
            sb.append(String.join("\n", corpus.trackALines));
        }
        sb.append('\n');
        return sb.toString();
    }

    // ── 轨道 A：巡检 ──────────────────────────────────────────

    static final class TrackARow {
        final EntryPatrolResult row;
        final String text;

        TrackARow(EntryPatrolResult row, String text) {
            this.row = row;
            this.text = text;
        }
    }

    static final class TrackASelection {
        final List<TrackARow> picked;
        final int chars;

        TrackASelection(List<TrackARow> picked, int chars) {
            this.picked = picked;
            this.chars = chars;
        }
    }

    /** 过滤垃圾行并逐行排版。 */
    static List<TrackARow> prepareTrackA(List<EntryPatrolResult> rows) {
        List<TrackARow> prepared = new ArrayList<TrackARow>();
        for (EntryPatrolResult row : rows) {
            if (row == null || !keepPatrolRow(row)) {
                continue;
            }
            prepared.add(new TrackARow(row, trackARow(row)));
        }
        return prepared;
    }

    /**
     * 过滤：{@code route} 为空且 {@code file_path} 为 {@code (project)} 的行；
     * {@code verdict=rejected} 且无路由、无类名的行；{@code authz_detail} 为空且没有文件形态证据的行。
     */
    static boolean keepPatrolRow(EntryPatrolResult row) {
        boolean hasRoute = StringUtils.hasText(row.getRoute());
        if (!hasRoute && "(project)".equals(row.getFilePath() == null ? "" : row.getFilePath().trim())) {
            return false;
        }
        if ("rejected".equals(row.getVerdict()) && !hasRoute && !StringUtils.hasText(row.getClassName())) {
            return false;
        }
        return StringUtils.hasText(row.getAuthzDetail()) || !fileRefs(row.getEvidenceRefsJson()).isEmpty();
    }

    /**
     * 巡检行：{@code - <HTTP方法> <route> | <class>#<method>:<line> | 框架=… | … | 论证=… | 证据=…}。
     * 没有路由的行（控制面）写「（无路由）」；布尔列渲染成「是 / 否」，空值写 {@code -}。
     */
    static String trackARow(EntryPatrolResult row) {
        StringBuilder sb = new StringBuilder("- ");
        if (StringUtils.hasText(row.getRoute())) {
            sb.append(orDash(collapse(row.getHttpMethod()))).append(' ').append(collapse(row.getRoute()));
        } else {
            sb.append("（无路由）");
        }
        sb.append(" | ").append(orDash(collapse(row.getClassName()))).append('#')
                .append(orDash(collapse(row.getMethodName()))).append(':')
                .append(row.getLineNumber() == null ? "0" : String.valueOf(row.getLineNumber()));
        sb.append(" | 框架=").append(orDash(collapse(row.getFramework())));
        sb.append(" | 类目=").append(orDash(collapse(row.getCategory())));
        sb.append(" | 判定=").append(orDash(collapse(row.getVerdict())));
        sb.append(" | 鉴权存在=").append(flag(row.getAuthzPresent()));
        sb.append(" | 控制有效=").append(flag(row.getControlEffective()));
        sb.append(" | 属主绑定=").append(flag(row.getOwnershipBinding()));
        sb.append(" | 外部ID=").append(flag(row.getTakesExternalId()));
        sb.append(" | 角色参数=").append(flag(row.getTakesRoleParam()));
        sb.append(" | 写操作=").append(flag(row.getWriteOperation()));
        sb.append(" | 论证=").append(clip(collapse(row.getAuthzDetail()), AUTHZ_DETAIL_MAX));
        List<String> refs = fileRefs(row.getEvidenceRefsJson());
        sb.append(" | 证据=").append(refs.isEmpty() ? "-" : String.join("、", refs));
        return sb.toString();
    }

    /** 布尔列：是 / 否 / -；自由文本（如属主绑定字段名）原样保留并限长。 */
    static String flag(Object value) {
        if (value == null) {
            return "-";
        }
        if (value instanceof Boolean) {
            return (Boolean) value ? "是" : "否";
        }
        String text = String.valueOf(value).trim();
        if (text.isEmpty()) {
            return "-";
        }
        String lower = text.toLowerCase(Locale.ROOT);
        if ("true".equals(lower) || "yes".equals(lower) || "y".equals(lower) || "1".equals(lower) || "是".equals(text)) {
            return "是";
        }
        if ("false".equals(lower) || "no".equals(lower) || "n".equals(lower) || "0".equals(lower) || "否".equals(text)) {
            return "否";
        }
        return clip(collapse(text), 40);
    }

    /**
     * 证据 {@code ref} 只收文件形态（{@code <路径或文件名>[:行号或行范围]}）：工具痕迹与叙事式 ref 不进语料；
     * 链式、复合 ref（{@code A.java:60→B.java:76}、{@code A.java:30 / B.java:65-68}）只取第一段。去重，最多 6 条。
     */
    static List<String> fileRefs(String evidenceRefsJson) {
        LinkedHashSet<String> refs = new LinkedHashSet<String>();
        if (!StringUtils.hasText(evidenceRefsJson)) {
            return new ArrayList<String>();
        }
        List<String> raw = new ArrayList<String>();
        try {
            for (Object item : JSON.parseArray(evidenceRefsJson)) {
                if (item instanceof Map) {
                    Object ref = ((Map<?, ?>) item).get("ref");
                    if (ref != null) {
                        raw.add(String.valueOf(ref));
                    }
                } else if (item != null) {
                    raw.add(String.valueOf(item));
                }
            }
        } catch (Exception e) {
            return new ArrayList<String>();
        }
        for (String ref : raw) {
            String fileRef = fileRefOf(ref);
            if (fileRef != null) {
                refs.add(fileRef);
                if (refs.size() >= MAX_REFS_PER_ROW) {
                    break;
                }
            }
        }
        return new ArrayList<String>(refs);
    }

    /** 单个 ref 的文件形态判定：不是文件形态返回 null。 */
    static String fileRefOf(String ref) {
        if (!StringUtils.hasText(ref)) {
            return null;
        }
        String first = CHAIN_SPLIT.split(ref.trim(), 2)[0].trim();
        if (first.isEmpty() || TOOL_TRACE_PREFIX.matcher(first).find() || CJK.matcher(first).find()) {
            return null;
        }
        // 「#方法名」只保留文件与行号：Class.java#method:20 → Class.java:20，Class.java#method → Class.java
        java.util.regex.Matcher suffix = KnowledgeEvidenceResolver.LINE_SUFFIX.matcher(first);
        String lineSuffix = suffix.find() ? suffix.group() : "";
        String filePart = first.substring(0, first.length() - lineSuffix.length());
        int hash = filePart.indexOf('#');
        if (hash >= 0) {
            filePart = filePart.substring(0, hash);
        }
        return FILE_PATH.matcher(filePart).matches() ? filePart + lineSuffix : null;
    }

    /** 路由前缀（前两段）；没有路由的行归入「控制面」，在前缀轮转里单独成组。 */
    static String patrolGroupKey(EntryPatrolResult row) {
        if (!StringUtils.hasText(row.getRoute())) {
            return "控制面";
        }
        String[] segments = row.getRoute().trim().split("\\?", 2)[0].split("/");
        List<String> kept = new ArrayList<String>();
        for (String segment : segments) {
            if (!segment.isEmpty()) {
                kept.add(segment);
                if (kept.size() == 2) {
                    break;
                }
            }
        }
        return "/" + String.join("/", kept);
    }

    /**
     * 行选择：各路由前缀轮流取（优先保留不同前缀），同一前缀内各种 {@code verdict} 混合保留，直到预算用尽。
     */
    static TrackASelection selectTrackA(List<TrackARow> rows, int budget) {
        Map<String, List<TrackARow>> groups = new LinkedHashMap<String, List<TrackARow>>();
        for (TrackARow row : rows) {
            List<TrackARow> group = groups.get(patrolGroupKey(row.row));
            if (group == null) {
                group = new ArrayList<TrackARow>();
                groups.put(patrolGroupKey(row.row), group);
            }
            group.add(row);
        }
        List<List<TrackARow>> lanes = new ArrayList<List<TrackARow>>();
        for (List<TrackARow> group : groups.values()) {
            List<TrackARow> sorted = new ArrayList<TrackARow>(group);
            sorted.sort((a, b) -> Long.compare(a.row.getId(), b.row.getId()));
            lanes.add(interleaveByVerdict(sorted));
        }
        // 前缀行数多的排前（稳定排序，同规模保持首次出现顺序）
        lanes.sort((a, b) -> Integer.compare(b.size(), a.size()));

        List<TrackARow> picked = new ArrayList<TrackARow>();
        int used = 0;
        int[] cursor = new int[lanes.size()];
        boolean[] done = new boolean[lanes.size()];
        boolean progressed;
        do {
            progressed = false;
            for (int i = 0; i < lanes.size(); i++) {
                if (done[i]) {
                    continue;
                }
                List<TrackARow> lane = lanes.get(i);
                if (cursor[i] >= lane.size()) {
                    done[i] = true;
                    continue;
                }
                int size = lane.get(cursor[i]).text.length() + 1;
                if (used + size > budget) {
                    done[i] = true;
                    continue;
                }
                picked.add(lane.get(cursor[i]));
                used += size;
                cursor[i]++;
                progressed = true;
            }
        } while (progressed);
        return new TrackASelection(picked, used);
    }

    /** 组内按 (verdict|控制有效) 分道，各道轮转取，保证各种判定混合出现。 */
    private static List<TrackARow> interleaveByVerdict(List<TrackARow> sorted) {
        Map<String, List<TrackARow>> byCombo = new LinkedHashMap<String, List<TrackARow>>();
        for (TrackARow row : sorted) {
            String key = row.row.getVerdict() + "|" + flag(row.row.getControlEffective());
            List<TrackARow> combo = byCombo.get(key);
            if (combo == null) {
                combo = new ArrayList<TrackARow>();
                byCombo.put(key, combo);
            }
            combo.add(row);
        }
        List<TrackARow> out = new ArrayList<TrackARow>(sorted.size());
        for (int i = 0; ; i++) {
            boolean any = false;
            for (List<TrackARow> combo : byCombo.values()) {
                if (i < combo.size()) {
                    out.add(combo.get(i));
                    any = true;
                }
            }
            if (!any) {
                break;
            }
        }
        return out;
    }

    // ── 轨道 B：缺陷 ──────────────────────────────────────────

    /**
     * 派生行的代表路径里，不在 {@code activePaths} 内的 ID（调用方按 ID 批量补取，只跳一跳）。
     */
    public static Set<Long> missingRepresentativeIds(List<VulnerabilityAuditPath> activePaths) {
        Set<Long> ids = new LinkedHashSet<Long>();
        Set<Long> known = new LinkedHashSet<Long>();
        for (VulnerabilityAuditPath path : activePaths) {
            if (path != null && path.getId() != null) {
                known.add(path.getId());
            }
        }
        for (VulnerabilityAuditPath path : activePaths) {
            Long derivedFrom = path == null ? null : path.getDerivedFrom();
            if (derivedFrom != null && !known.contains(derivedFrom)) {
                ids.add(derivedFrom);
            }
        }
        return ids;
    }

    /** 只保留带非空审计结果的路径行。 */
    public static List<VulnerabilityAuditPath> pathsWithResult(List<VulnerabilityAuditPath> paths) {
        List<VulnerabilityAuditPath> kept = new ArrayList<VulnerabilityAuditPath>();
        for (VulnerabilityAuditPath path : paths) {
            if (path != null && StringUtils.hasText(path.getAiAuditResult())) {
                kept.add(path);
            }
        }
        return kept;
    }

    /**
     * 缺陷行：只保留在路径表有非空结果的缺陷；派生行取代表路径的论证；
     * 同组（去重键取 {@code derived_from}，根路径取自身 ID）只在首行写摘要。
     */
    static List<TrackBRow> buildTrackB(List<VulnerabilityDTO> audited, List<VulnerabilityAuditPath> activePaths,
                                       Map<Long, VulnerabilityAuditPath> pathById) {
        Map<Long, List<VulnerabilityAuditPath>> byDefect = new LinkedHashMap<Long, List<VulnerabilityAuditPath>>();
        for (VulnerabilityAuditPath path : pathsWithResult(activePaths)) {
            List<VulnerabilityAuditPath> paths = byDefect.get(path.getVulnerabilityId());
            if (paths == null) {
                paths = new ArrayList<VulnerabilityAuditPath>();
                byDefect.put(path.getVulnerabilityId(), paths);
            }
            paths.add(path);
        }
        List<TrackBRow> rows = new ArrayList<TrackBRow>();
        Map<Long, Long> seenGroup = new LinkedHashMap<Long, Long>();
        for (VulnerabilityDTO defect : audited) {
            List<VulnerabilityAuditPath> active = byDefect.get(defect.getId());
            if (active == null || active.isEmpty()) {
                continue;
            }
            VulnerabilityAuditPath first = active.get(0);
            VulnerabilityAuditPath representative = first.getDerivedFrom() != null
                    ? pathById.get(first.getDerivedFrom()) : first;
            boolean representativeFound = representative != null && StringUtils.hasText(representative.getAiAuditResult());
            String line = "- #" + defect.getId()
                    + (StringUtils.hasText(defect.getType()) ? " " + collapse(defect.getType()) : "")
                    + " | " + defectLocation(defect)
                    + " | 判定：" + orDash(collapse(defect.getAiAuditConclusion()))
                    + " | 路径数=" + active.size()
                    + " | 链上类: " + chainClasses(active);
            Long groupKey = first.getDerivedFrom() != null ? first.getDerivedFrom() : first.getId();
            String body;
            boolean dedup = false;
            if (seenGroup.containsKey(groupKey)) {
                body = "同组，论证见 #" + seenGroup.get(groupKey);
                dedup = true;
            } else {
                body = digest(representativeFound ? representative.getAiAuditResult() : null);
                seenGroup.put(groupKey, defect.getId());
            }
            List<String> stamps = new ArrayList<String>();
            for (VulnerabilityAuditPath path : active) {
                stamps.add(path.getId() + "@" + path.getUpdatedAt());
            }
            rows.add(new TrackBRow(defect, line + " | 论证: " + body, String.valueOf(groupKey), dedup,
                    dedup || representativeFound, stamps));
        }
        return rows;
    }

    /** {@code <类全限定名或文件路径>#<方法>:<行号>}；没有行号时省略行号，文件与类名不裁剪。 */
    static String defectLocation(VulnerabilityDTO defect) {
        StringBuilder sb = new StringBuilder(orDash(collapse(defect.getFile())));
        sb.append('#').append(orDash(collapse(defect.getMethodName())));
        int line = 0;
        if (defect.getLine() != null) {
            try {
                line = Integer.parseInt(defect.getLine().trim());
            } catch (NumberFormatException ignored) {
                // 行号非数字按没有行号处理
            }
        }
        if (line > 0) {
            sb.append(':').append(line);
        }
        return sb.toString();
    }

    /**
     * 代表路径论证的字段摘要：字段按白名单顺序，每字段正文上限 {@value #FIELD_CAP} 字，
     * 整段（含字段名）≤ {@value #ROW_B_MAX}；额度用不完的顺延给后面的字段。
     * 结构不认识时回退为「判定码 + 逐路径结论」。
     */
    static String digest(String aiAuditResult) {
        if (!StringUtils.hasText(aiAuditResult)) {
            return "";
        }
        List<String[]> fields = new ArrayList<String[]>();
        JSONObject answer = parseObject(aiAuditResult);
        if (answer != null) {
            String reviewReason = answer.getString("review_reason");
            if (StringUtils.hasText(reviewReason)) {
                fields.add(new String[]{"review_reason", collapse(reviewReason)});
            }
            for (String key : DIGEST_FIELDS) {
                Object value = answer.get(key);
                if (value == null) {
                    continue;
                }
                String text = collapse(value instanceof String ? (String) value : JSON.toJSONString(value));
                if (!text.isEmpty()) {
                    fields.add(new String[]{key, text});
                }
            }
        }
        if (fields.isEmpty()) {
            String fallback = CrossDefectContextPrompts.buildPriorResultDigest(aiAuditResult);
            return fallback == null ? "" : fallback;
        }
        List<String> parts = new ArrayList<String>();
        int left = ROW_B_MAX;
        for (String[] field : fields) {
            String label = FIELD_LABELS.get(field[0]) + "=";
            int separator = parts.isEmpty() ? 0 : 3;
            int room = left - separator - label.length();
            if (room <= 20) {
                break;
            }
            int cap = Math.min(FIELD_CAP, room);
            String text = field[1];
            String piece = text.length() <= cap ? text : text.substring(0, cap - 1) + "…";
            parts.add(label + piece);
            left -= separator + label.length() + piece.length();
        }
        return String.join(" ; ", parts);
    }

    private static JSONObject parseObject(String text) {
        try {
            return JSON.parseObject(text.trim());
        } catch (Exception e) {
            return null;
        }
    }

    /** 链上类：取自各路径 {@code callGraphJson} 的 {@code className}，去重，排除平台类，最多 8 个。 */
    static String chainClasses(List<VulnerabilityAuditPath> paths) {
        List<String> names = new ArrayList<String>();
        for (VulnerabilityAuditPath path : paths) {
            if (StringUtils.hasText(path.getCallGraphJson())) {
                try {
                    collectClassNames(JSON.parse(path.getCallGraphJson()), names, 0);
                } catch (Exception e) {
                    // 不是 JSON 的调用图按没有类名处理
                }
            }
        }
        LinkedHashSet<String> distinct = new LinkedHashSet<String>();
        for (String name : names) {
            if (!isPlatformClass(name)) {
                distinct.add(name);
                if (distinct.size() >= MAX_CHAIN_CLASSES) {
                    break;
                }
            }
        }
        return distinct.isEmpty() ? "-" : String.join(", ", distinct);
    }

    private static void collectClassNames(Object value, List<String> acc, int depth) {
        if (value == null || depth > 12) {
            return;
        }
        if (value instanceof String) {
            String text = ((String) value).trim();
            if (text.startsWith("{") || text.startsWith("[")) {
                try {
                    collectClassNames(JSON.parse(text), acc, depth + 1);
                } catch (Exception e) {
                    // 字符串里不是 JSON
                }
            }
            return;
        }
        if (value instanceof Collection) {
            for (Object item : (Collection<?>) value) {
                collectClassNames(item, acc, depth + 1);
            }
            return;
        }
        if (value instanceof Map) {
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if ("className".equals(entry.getKey()) && entry.getValue() instanceof String) {
                    acc.add((String) entry.getValue());
                }
                collectClassNames(entry.getValue(), acc, depth + 1);
            }
        }
    }

    static boolean isPlatformClass(String className) {
        for (String prefix : PLATFORM_CLASS_PREFIXES) {
            if (className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 预算内的缺陷行：超出时先压缩单行摘要（从右侧裁剪，保留行首的定位与判定），再从最旧的行开始减少。
     */
    static List<String> fitTrackB(List<TrackBRow> rows, int cap) {
        if (rows.isEmpty()) {
            return new ArrayList<String>();
        }
        List<String> lines = new ArrayList<String>();
        for (TrackBRow row : rows) {
            lines.add(row.line);
        }
        boolean compressible = true;
        while (charsOf(lines) > cap && compressible) {
            compressible = false;
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                if (line.length() > TRACK_B_ROW_MIN_CHARS) {
                    int target = Math.max(TRACK_B_ROW_MIN_CHARS, line.length() - TRACK_B_ROW_COMPRESS_STEP);
                    lines.set(i, clip(dropEllipsis(line), target));
                    compressible = true;
                }
            }
        }
        while (charsOf(lines) > cap && lines.size() > 1) {
            lines.remove(lines.size() - 1);
        }
        return lines;
    }

    private static String dropEllipsis(String text) {
        return text.endsWith("…") ? text.substring(0, text.length() - 1) : text;
    }

    // ── 签名与通用工具 ────────────────────────────────────────

    /**
     * 语料签名：巡检行（{@code id}、{@code created_at}）+ 缺陷轨道的路径行（{@code id}、{@code updated_at}）
     * + 所选缺陷 ID。{@code vulnerabilities} 表没有更新时间列，路径行的更新时间即审计结论的落库时间。
     */
    static String signature(List<TrackARow> trackA, List<TrackBRow> trackB) {
        StringBuilder sb = new StringBuilder();
        Map<Long, String> patrolStamps = new TreeMap<Long, String>();
        for (TrackARow row : trackA) {
            patrolStamps.put(row.row.getId(), String.valueOf(row.row.getCreatedAt()));
        }
        for (Map.Entry<Long, String> stamp : patrolStamps.entrySet()) {
            sb.append("A").append(stamp.getKey()).append('@').append(stamp.getValue()).append('\n');
        }
        Map<Long, List<String>> pathStamps = new TreeMap<Long, List<String>>();
        for (TrackBRow row : trackB) {
            pathStamps.put(row.defect.getId(), row.pathStamps);
        }
        for (Map.Entry<Long, List<String>> entry : pathStamps.entrySet()) {
            sb.append('D').append(entry.getKey());
            for (String stamp : entry.getValue()) {
                sb.append('|').append(stamp);
            }
            sb.append('\n');
        }
        return sha256(sb.toString());
    }

    private static String sha256(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte value : hash) {
                hex.append(String.format(Locale.ROOT, "%02x", value & 0xff));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int charsOf(List<String> lines) {
        int chars = 0;
        for (String line : lines) {
            chars += line.length() + 1;
        }
        return chars;
    }

    static boolean hasText(String text) {
        return StringUtils.hasText(text);
    }

    static String collapse(String text) {
        if (text == null) {
            return "";
        }
        return WHITESPACE.matcher(text).replaceAll(" ").trim();
    }

    private static String orDash(String text) {
        return StringUtils.hasText(text) ? text : "-";
    }

    private static String clip(String text, int max) {
        if (text == null) {
            return "";
        }
        return text.length() <= max ? text : text.substring(0, max) + "…";
    }
}
