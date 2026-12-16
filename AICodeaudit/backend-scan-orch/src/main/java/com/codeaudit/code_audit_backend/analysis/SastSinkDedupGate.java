package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.SastScanProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 同任务重复链路的无损折叠闸门（TODO-249；方案与论证见
 * {@code docs/sast-sink-rule-group-dedup-dev-design.md}）。
 *
 * <p>两条硬约束：不显示重复的链路、漏报零增量。做法是「只在可证明不丢信息时折叠」——
 * 候选行 X 与某保留行 Y 同时满足以下三条才折叠，否则照旧落行：</p>
 * <ol>
 *   <li>F1：同一 sink（类型 + 类 + 行号）；</li>
 *   <li>F2：同一条链（链身份相同），或 X 自身没有链信息；</li>
 *   <li>F3：X 的判定与置信度都不高于 Y。</li>
 * </ol>
 *
 * <p>同一条链有多条命中时保留最强的一条（判定 &gt; 置信度 &gt; 严重度 &gt; ruleId），
 * 选择只取决于候选自身属性，与遍历顺序无关。折叠只针对「本会落漏洞行」的候选；
 * 只落证据的负判定行不参与，也不占位。</p>
 *
 * <p>三种模式（{@code scan.sast.sink-dedup-mode}）：{@code off} 与现状逐行一致；
 * {@code shadow} 照常落行，只判定并记日志（上线前对拍用）；{@code on} 执行折叠。</p>
 *
 * <p>本类不持有跨任务状态：每次 {@link #plan} 都是一次通道内的完整决策。</p>
 */
@Slf4j
@Component
public class SastSinkDedupGate {

    public static final String CHANNEL_CPG = "CPG";
    public static final String CHANNEL_ARTIFACT_DETECTOR = "ARTIFACT_DETECTOR";
    public static final String CHANNEL_JAVA_DEEP = "JAVA_DEEP";
    public static final String CHANNEL_GO_DEEP = "GO_DEEP";
    public static final String CHANNEL_PYTHON = "PYTHON";
    public static final String CHANNEL_NODE = "NODE";
    public static final String CHANNEL_PHP = "PHP";
    public static final String CHANNEL_CPP = "CPP";
    public static final String CHANNEL_CSHARP = "CSHARP";

    /** 单次通道决策内逐条日志的条数上限：超大项目折叠上千条时不刷屏，其余只进汇总。 */
    private static final int MAX_EVENT_LOG_LINES = 2000;

    private static final double CONFIDENCE_EPSILON = 1e-9d;

    private static final Pattern TRAILING_NUMBER = Pattern.compile("^(?:.*[^0-9])?([0-9]+)$");

    /** 源码根标记 → 根标签。测试源码的 sink 身份带 test: 前缀，不与主源码同类名互相折叠。 */
    private static final String[][] SOURCE_ROOTS = {
            {"src/main/java/", ""},
            {"src/test/java/", "test:"}};

    /** 去扩展名的源码后缀：类名与源码路径归一到同一类身份时使用；其它后缀原样保留。 */
    private static final String[] CLASS_FILE_EXTENSIONS = {".java", ".class", ".kt", ".scala", ".groovy"};

    private static final String[] CLASSPATH_PREFIXES = {"BOOT-INF/classes/", "WEB-INF/classes/"};

    private final SastScanProperties properties;
    private final Mode fixedMode;
    private final boolean[] unknownModeWarned = new boolean[1];

    @Autowired
    public SastSinkDedupGate(SastScanProperties properties) {
        this.properties = properties;
        this.fixedMode = null;
    }

    private SastSinkDedupGate(Mode fixedMode) {
        this.properties = null;
        this.fixedMode = fixedMode;
    }

    /** 模式固定的实例（单测与离线工具用）。 */
    public static SastSinkDedupGate fixed(Mode mode) {
        return new SastSinkDedupGate(mode != null ? mode : Mode.OFF);
    }

    public enum Mode {
        OFF,
        SHADOW,
        ON
    }

    public Mode mode() {
        if (fixedMode != null) {
            return fixedMode;
        }
        String raw = properties != null ? properties.getSinkDedupMode() : null;
        if (!StringUtils.hasText(raw)) {
            return Mode.SHADOW;
        }
        try {
            return Mode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            if (!unknownModeWarned[0]) {
                unknownModeWarned[0] = true;
                log.warn("scan.sast.sink-dedup-mode 取值无法识别: {}（可选 off / shadow / on），按 shadow 处理", raw);
            }
            return Mode.SHADOW;
        }
    }

    // ---------------------------------------------------------------- 身份键

    /** 规则类型归一：与各引擎 SQL 注入判定同一口径（大写、- 视同 _）。空白返回空串。 */
    public static String normalizeType(String type) {
        return type == null ? "" : type.trim().replace('-', '_').toUpperCase(Locale.ROOT);
    }

    /**
     * 类身份：{@code className} 优先（全限定类名，内部类截到外层类），缺失时由文件路径推导
     * （剥 classes 前缀、有源码根标记则截取其后、Java 系后缀去扩展名、/ 换成 .）。
     * 两边都推不出返回 null——不参与折叠。
     */
    public static String classIdentity(String className, String file) {
        String fromClass = fromClassName(className);
        if (fromClass != null) {
            return fromClass;
        }
        return fromFilePath(file);
    }

    /**
     * sink 调用点身份：{@code TYPE|class|line}。行号缺失或类身份推不出返回 null（不参与折叠）。
     */
    public static String sinkKey(String type, String className, String file, Integer line) {
        String normalizedType = normalizeType(type);
        if (normalizedType.isEmpty() || line == null || line.intValue() <= 0) {
            return null;
        }
        String location = classIdentity(className, file);
        if (location == null) {
            return null;
        }
        return normalizedType + "|" + location + "|" + line.intValue();
    }

    /**
     * 证据步序列的链身份：逐步取 logicalId，缺失时用 文件#方法#行。没有任何可识别节点返回 null
     * （视为没有链信息）。只用节点身份，不用 role/kind 等随规则变化的标注。
     */
    public static String evidenceChainKey(List<EvidenceStep> evidence) {
        if (evidence == null || evidence.isEmpty()) {
            return null;
        }
        StringBuilder key = new StringBuilder();
        for (EvidenceStep step : evidence) {
            if (step == null) {
                continue;
            }
            String identity = null;
            if (StringUtils.hasText(step.getLogicalId())) {
                identity = step.getLogicalId().trim();
            } else if (StringUtils.hasText(step.getFile()) || StringUtils.hasText(step.getMethodName())) {
                identity = text(step.getFile()) + "#" + text(step.getMethodName()) + "#"
                        + (step.getLine() == null ? "" : String.valueOf(step.getLine()));
            }
            if (identity == null) {
                continue;
            }
            if (key.length() > 0) {
                key.append("->");
            }
            key.append(identity);
        }
        return key.length() == 0 ? null : key.toString();
    }

    /** worker 通道（UnifiedFinding）的候选抽取：位置取 finding 自身的文件与行号。 */
    public static Candidate candidateOf(UnifiedFinding finding) {
        if (finding == null) {
            return null;
        }
        return Candidate.of(finding.getType(),
                sinkKey(finding.getType(), null, finding.getFile(), finding.getLine()),
                evidenceChainKey(finding.getEvidence()),
                finding.getRuleCode(), finding.getProofStatus(), finding.getConfidenceScore(),
                finding.getSeverity());
    }

    private static String fromClassName(String className) {
        if (!StringUtils.hasText(className)) {
            return null;
        }
        String value = className.trim().replace('/', '.');
        int inner = value.indexOf('$');
        if (inner > 0) {
            value = value.substring(0, inner);
        }
        // 只接受标识符链：排除描述性文本或无法归一的节点标签
        if (!value.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*")) {
            return null;
        }
        return value;
    }

    private static String fromFilePath(String file) {
        if (!StringUtils.hasText(file)) {
            return null;
        }
        String path = file.trim().replace('\\', '/');
        while (path.startsWith("./")) {
            path = path.substring(2);
        }
        if (path.startsWith("/")) {
            path = path.substring(1);
        }
        for (String prefix : CLASSPATH_PREFIXES) {
            if (path.startsWith(prefix)) {
                path = path.substring(prefix.length());
                break;
            }
        }
        String rootTag = "";
        String rest = null;
        for (String[] root : SOURCE_ROOTS) {
            String dir = root[0];
            int at = path.indexOf(dir);
            if (at == 0 || (at > 0 && path.charAt(at - 1) == '/')) {
                rest = path.substring(at + dir.length());
                rootTag = root[1];
                break;
            }
        }
        if (rest == null) {
            rest = path;
        }
        rest = stripClassFileExtension(rest);
        if (!StringUtils.hasText(rest)) {
            return null;
        }
        return rootTag + rest.replace('/', '.');
    }

    private static String stripClassFileExtension(String path) {
        int slash = path.lastIndexOf('/');
        String name = slash >= 0 ? path.substring(slash + 1) : path;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String extension : CLASS_FILE_EXTENSIONS) {
            if (lower.endsWith(extension) && name.length() > extension.length()) {
                return path.substring(0, path.length() - extension.length());
            }
        }
        return path;
    }

    private static String text(String value) {
        return value == null ? "" : value.trim();
    }

    // ---------------------------------------------------------------- 决策

    public enum Reason {
        /** 未评估（off 模式、空计划，或条目不在本计划内）：闸门没有参与，照常落行。 */
        NOT_EVALUATED("not-evaluated"),
        /** 身份信息不全（类型、链身份与 sink 身份都没有），不参与折叠。 */
        NOT_FOLDABLE("not-foldable"),
        /** 该链（或该 sink）的最强命中，保留。 */
        RETAINED_STRONGEST("retained-strongest"),
        /** F1+F2 同链：折叠进同链最强命中。 */
        FOLD_SAME_CHAIN("fold:same-chain"),
        /** F1+F3 且自身没有链信息：折叠进同 sink 的保留行。 */
        FOLD_NO_CHAIN_INFO("fold:no-chain-info"),
        /** 跨通道：上游通道已在同 sink 保留同行/更强行，且链一致或自身无链信息。 */
        FOLD_CROSS_CHANNEL("fold:cross-channel"),
        /** 同 sink 但链不同（多路径），保留。 */
        KEPT_CHAIN_DIFFERS("kept:chain-differs"),
        /** 同 sink 但判定或置信度高于保留行，保留（折叠会降级）。 */
        KEPT_STRONGER("kept:stronger");

        private final String label;

        Reason(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** 轻量候选：通道从行 / finding 抽取，闸门不接触证据对象。 */
    public static final class Candidate {
        private final String type;
        private final String sinkKey;
        /** 链身份；null 表示没有链信息。 */
        private final String chainKey;
        private final String ruleCode;
        private final FindingVerdict verdict;
        private final Double confidence;
        private final String severity;

        private Candidate(String type, String sinkKey, String chainKey, String ruleCode,
                          FindingVerdict verdict, Double confidence, String severity) {
            this.type = normalizeType(type);
            this.sinkKey = StringUtils.hasText(sinkKey) ? sinkKey.trim() : null;
            this.chainKey = StringUtils.hasText(chainKey) ? chainKey.trim() : null;
            this.ruleCode = StringUtils.hasText(ruleCode) ? ruleCode.trim() : "";
            // 与落库同一口径：判定缺失在落库入口会补成 CANDIDATE
            this.verdict = verdict != null ? verdict : FindingVerdict.CANDIDATE;
            this.confidence = confidence;
            this.severity = StringUtils.hasText(severity) ? severity.trim() : null;
        }

        public static Candidate of(String type, String sinkKey, String chainKey, String ruleCode,
                                   FindingVerdict verdict, Double confidence, String severity) {
            return new Candidate(type, sinkKey, chainKey, ruleCode, verdict, confidence, severity);
        }

        boolean participates() {
            return !type.isEmpty() && (chainKey != null || sinkKey != null);
        }

        public String getType() {
            return type;
        }

        public String getSinkKey() {
            return sinkKey;
        }

        public String getChainKey() {
            return chainKey;
        }

        public String getRuleCode() {
            return ruleCode;
        }

        public FindingVerdict getVerdict() {
            return verdict;
        }

        public Double getConfidence() {
            return confidence;
        }
    }

    /** 上游通道保留行在索引里的一条记录。 */
    public static final class Entry {
        private final String chainKey;
        private final FindingVerdict verdict;
        private final double confidence;
        private final String ruleCode;

        Entry(String chainKey, FindingVerdict verdict, double confidence, String ruleCode) {
            this.chainKey = chainKey;
            this.verdict = verdict;
            this.confidence = confidence;
            this.ruleCode = ruleCode;
        }

        public String getRuleCode() {
            return ruleCode;
        }

        public String getChainKey() {
            return chainKey;
        }
    }

    /** 保留索引：sinkKey → 该 sink 上的保留行。随引擎结果显式传给下游通道，不落全局注册表。 */
    public static final class RetainedIndex {
        private static final RetainedIndex EMPTY = new RetainedIndex(
                Collections.<String, List<Entry>>emptyMap());

        private final Map<String, List<Entry>> bySinkKey;

        private RetainedIndex(Map<String, List<Entry>> bySinkKey) {
            this.bySinkKey = bySinkKey;
        }

        public static RetainedIndex empty() {
            return EMPTY;
        }

        public boolean isEmpty() {
            return bySinkKey.isEmpty();
        }

        public int sinkCount() {
            return bySinkKey.size();
        }

        List<Entry> entries(String sinkKey) {
            List<Entry> entries = bySinkKey.get(sinkKey);
            return entries != null ? entries : Collections.<Entry>emptyList();
        }
    }

    /** 一次通道决策的计数。 */
    public static final class Stats {
        private int items;
        private int participating;
        private int folded;
        private final Map<Reason, Integer> byReason = new TreeMap<Reason, Integer>();
        private final Map<String, Integer> foldedByRule = new TreeMap<String, Integer>();

        void record(Reason reason) {
            Integer previous = byReason.get(reason);
            byReason.put(reason, previous == null ? 1 : previous + 1);
            if (isFoldReason(reason)) {
                folded++;
            }
        }

        void foldedRule(String ruleCode) {
            Integer previous = foldedByRule.get(ruleCode);
            foldedByRule.put(ruleCode, previous == null ? 1 : previous + 1);
        }

        public static boolean isFoldReason(Reason reason) {
            return reason == Reason.FOLD_SAME_CHAIN
                    || reason == Reason.FOLD_NO_CHAIN_INFO
                    || reason == Reason.FOLD_CROSS_CHANNEL;
        }

        public int getFolded() {
            return folded;
        }

        public int getParticipating() {
            return participating;
        }

        public int getItems() {
            return items;
        }

        public int count(Reason reason) {
            Integer value = byReason.get(reason);
            return value == null ? 0 : value;
        }

        public Map<String, Integer> getFoldedByRule() {
            return Collections.unmodifiableMap(foldedByRule);
        }
    }

    /** 单条候选的判定结果。 */
    public static final class Decision {
        private final boolean fold;
        private final Reason reason;
        private final String targetRuleCode;
        private final String severityFloor;

        Decision(boolean fold, Reason reason, String targetRuleCode, String severityFloor) {
            this.fold = fold;
            this.reason = reason;
            this.targetRuleCode = targetRuleCode;
            this.severityFloor = severityFloor;
        }

        static Decision keep(Reason reason) {
            return new Decision(false, reason, null, null);
        }

        /** 是否判定为折叠（shadow 模式下为真但不执行）。 */
        public boolean isFold() {
            return fold;
        }

        public Reason getReason() {
            return reason;
        }

        public String getTargetRuleCode() {
            return targetRuleCode;
        }
    }

    /** 一次通道决策的完整结果：逐条判定 + 保留索引 + 计数。 */
    public static final class ChannelPlan<T> {
        private final Mode mode;
        private final String channel;
        private final IdentityHashMap<Object, Decision> decisions;
        private final RetainedIndex retainedIndex;
        private final Stats stats;
        /** 通道内折叠：被折叠行 → 它折叠进的保留行（同一对象）。 */
        private final IdentityHashMap<Object, Object> foldTargets;
        /** 参与折叠且被保留的行（带建索引所需的属性），按输入顺序。 */
        private final List<RetainedRow> retainedRows;

        ChannelPlan(Mode mode, String channel, IdentityHashMap<Object, Decision> decisions,
                    RetainedIndex retainedIndex, Stats stats) {
            this(mode, channel, decisions, retainedIndex, stats,
                    new IdentityHashMap<Object, Object>(), new ArrayList<RetainedRow>());
        }

        ChannelPlan(Mode mode, String channel, IdentityHashMap<Object, Decision> decisions,
                    RetainedIndex retainedIndex, Stats stats,
                    IdentityHashMap<Object, Object> foldTargets, List<RetainedRow> retainedRows) {
            this.mode = mode;
            this.channel = channel;
            this.decisions = decisions;
            this.retainedIndex = retainedIndex;
            this.stats = stats;
            this.foldTargets = foldTargets;
            this.retainedRows = retainedRows;
        }

        /** 空计划：不折叠、不调整（闸门未接入或模式为 off）。 */
        public static <T> ChannelPlan<T> inert() {
            return new ChannelPlan<T>(Mode.OFF, null, new IdentityHashMap<Object, Decision>(),
                    RetainedIndex.empty(), new Stats());
        }

        /** 该条是否折叠（仅 on 模式为真）。 */
        public boolean fold(T item) {
            if (mode != Mode.ON || item == null) {
                return false;
            }
            Decision decision = decisions.get(item);
            return decision != null && decision.fold;
        }

        /** 保留行应取的最低严重度；不需要调整返回 null（仅 on 模式返回）。 */
        public String severityFloor(T item) {
            if (mode != Mode.ON || item == null) {
                return null;
            }
            Decision decision = decisions.get(item);
            return decision != null ? decision.severityFloor : null;
        }

        /** 该条的判定结果；未评估（off 模式、空计划）或不在本计划内的条目返回「不折叠」。 */
        public Decision decision(T item) {
            Decision decision = item != null ? decisions.get(item) : null;
            return decision != null ? decision : Decision.keep(Reason.NOT_EVALUATED);
        }

        public Mode mode() {
            return mode;
        }

        /** 按判定得到的保留索引（shadow 对拍用：表示「若开启会保留什么」）。 */
        public RetainedIndex retainedIndex() {
            return retainedIndex;
        }

        /**
         * 只含确实落成了漏洞行的保留行的索引——交给下游通道做跨通道折叠。保留行自己没落成时，
         * 它所在的 sink 不算已被覆盖，下游同 sink 的行不能被它吸收。
         */
        public RetainedIndex retainedIndex(Predicate<T> landed) {
            if (retainedRows.isEmpty() || landed == null) {
                return RetainedIndex.empty();
            }
            Map<String, List<Entry>> index = new LinkedHashMap<String, List<Entry>>();
            for (RetainedRow row : retainedRows) {
                @SuppressWarnings("unchecked")
                T item = (T) row.item;
                if (!landed.test(item)) {
                    continue;
                }
                List<Entry> entries = index.get(row.sinkKey);
                if (entries == null) {
                    entries = new ArrayList<Entry>();
                    index.put(row.sinkKey, entries);
                }
                entries.add(new Entry(row.chainKey, row.verdict, row.confidence, row.ruleCode));
            }
            return index.isEmpty() ? RetainedIndex.empty() : new RetainedIndex(index);
        }

        /** 该行在通道内折叠进的保留行；未折叠或跨通道折叠（目标在上游通道）返回 null。 */
        public T localTarget(T item) {
            if (item == null || foldTargets.isEmpty()) {
                return null;
            }
            Object target = foldTargets.get(item);
            @SuppressWarnings("unchecked")
            T typed = target != null ? (T) target : null;
            return typed;
        }

        public Stats stats() {
            return stats;
        }
    }

    /** 被保留的一行及其建索引所需的属性。 */
    private static final class RetainedRow {
        private final Object item;
        private final String sinkKey;
        private final String chainKey;
        private final FindingVerdict verdict;
        private final double confidence;
        private final String ruleCode;

        RetainedRow(Object item, Candidate candidate, double confidence) {
            this.item = item;
            this.sinkKey = candidate.sinkKey;
            this.chainKey = candidate.chainKey;
            this.verdict = candidate.verdict;
            this.confidence = confidence;
            this.ruleCode = candidate.ruleCode;
        }
    }

    /** 落库前把保留行的严重度抬到决策给出的下限（同链折叠时取强，不降级）。 */
    public static void applySeverityFloor(ChannelPlan<UnifiedFinding> plan, UnifiedFinding finding) {
        String floor = plan.severityFloor(finding);
        if (floor != null) {
            finding.setSeverity(floor);
        }
    }

    /**
     * worker 通道（UnifiedFinding 列表）的通道内决策。只有 {@code landsVulnerabilityRow} 为真的
     * finding 才是候选——该谓词必须与落库时「是否落漏洞行」是同一个判断，否则被跳过的行可能被选为
     * 保留行而把本该落的行折叠掉。
     */
    public ChannelPlan<UnifiedFinding> planFindings(String channel,
                                                    List<UnifiedFinding> findings,
                                                    Predicate<UnifiedFinding> landsVulnerabilityRow) {
        return plan(channel, findings,
                finding -> landsVulnerabilityRow.test(finding) ? candidateOf(finding) : null, null);
    }

    /**
     * 通道接入的统一入口：闸门未装配（单测手工构造、离线工具）时返回空计划——不折叠、不调整，
     * 逐行落库与接入前一致。
     */
    public static ChannelPlan<UnifiedFinding> planFindingsIfPresent(SastSinkDedupGate gate,
                                                                    String channel,
                                                                    List<UnifiedFinding> findings,
                                                                    Predicate<UnifiedFinding> landsVulnerabilityRow) {
        return gate != null
                ? gate.planFindings(channel, findings, landsVulnerabilityRow)
                : SastSinkDedupGate.ChannelPlan.<UnifiedFinding>inert();
    }

    /**
     * 折叠模式与计数写入引擎已建好的 stageMetrics（没有就不写，逐通道汇总日志才是完整记录）。
     */
    public static void recordStageMetrics(AnalysisResult result, ChannelPlan<?> plan) {
        if (result == null || result.getMetrics() == null || plan == null) {
            return;
        }
        Map<String, Object> stageMetrics = result.getMetrics().getStageMetrics();
        if (stageMetrics == null) {
            return;
        }
        stageMetrics.put("sinkDedupMode", plan.mode().name());
        stageMetrics.put("sinkDedupFoldedCount", plan.stats().getFolded());
    }

    /**
     * 一次通道内的完整决策。
     *
     * @param channel   通道名（日志与计数用）
     * @param items     本通道全部条目，顺序即落库顺序
     * @param extractor 条目 → 轻量候选；返回 null 表示不是候选（只落证据 / 被通道规则跳过）
     * @param upstream  上游通道的保留索引（跨通道折叠用），可为 null
     */
    public <T> ChannelPlan<T> plan(String channel,
                                   List<T> items,
                                   Function<T, Candidate> extractor,
                                   RetainedIndex upstream) {
        Mode mode = mode();
        String channelName = channel != null ? channel : "UNKNOWN";
        IdentityHashMap<Object, Decision> decisions = new IdentityHashMap<Object, Decision>();
        Stats stats = new Stats();
        if (mode == Mode.OFF || items == null || items.isEmpty()) {
            return new ChannelPlan<T>(mode, channelName, decisions, RetainedIndex.empty(), stats);
        }
        stats.items = items.size();
        List<Slot> slots = new ArrayList<Slot>();
        for (int i = 0; i < items.size(); i++) {
            T item = items.get(i);
            if (item == null) {
                continue;
            }
            Candidate candidate = null;
            try {
                candidate = extractor.apply(item);
            } catch (RuntimeException extractionError) {
                // 抽取失败按「不折叠」处理：折叠是优化，绝不能因为算不出身份而丢行
                log.debug("[SAST-SINK-DEDUP] 候选抽取失败，按不折叠处理 channel={} index={} reason={}",
                        channelName, i, extractionError.getMessage());
            }
            if (candidate == null || !candidate.participates()) {
                decisions.put(item, Decision.keep(Reason.NOT_FOLDABLE));
                continue;
            }
            slots.add(new Slot(i, candidate));
        }
        stats.participating = slots.size();

        RetainedIndex upstreamIndex = upstream != null ? upstream : RetainedIndex.empty();
        EventLog events = new EventLog(mode, channelName);

        // 1) 同类型同链：每个等价类保留最强一条
        Map<String, List<Slot>> chainClasses = new LinkedHashMap<String, List<Slot>>();
        List<Slot> bareSlots = new ArrayList<Slot>();
        for (Slot slot : slots) {
            if (slot.candidate.chainKey != null) {
                String classKey = slot.candidate.type + "\u0000" + slot.candidate.chainKey;
                List<Slot> members = chainClasses.get(classKey);
                if (members == null) {
                    members = new ArrayList<Slot>();
                    chainClasses.put(classKey, members);
                }
                members.add(slot);
            } else {
                bareSlots.add(slot);
            }
        }
        for (List<Slot> members : chainClasses.values()) {
            Slot best = strongest(members);
            best.decision = Decision.keep(Reason.RETAINED_STRONGEST);
            raiseSeverityFloor(best, best.candidate.severity);
            for (Slot other : members) {
                if (other != best) {
                    fold(other, Reason.FOLD_SAME_CHAIN, best, stats, events);
                    raiseSeverityFloor(best, other.candidate.severity);
                }
            }
        }

        // 2) 没有链信息的候选：按 sink 归组
        Map<String, List<Slot>> bareBySink = new LinkedHashMap<String, List<Slot>>();
        for (Slot slot : bareSlots) {
            List<Slot> group = bareBySink.get(slot.candidate.sinkKey);
            if (group == null) {
                group = new ArrayList<Slot>();
                bareBySink.put(slot.candidate.sinkKey, group);
            }
            group.add(slot);
        }
        Map<String, List<Slot>> retainedChainBySink = new LinkedHashMap<String, List<Slot>>();
        for (Slot slot : slots) {
            if (slot.retained && slot.candidate.chainKey != null && slot.candidate.sinkKey != null) {
                List<Slot> anchors = retainedChainBySink.get(slot.candidate.sinkKey);
                if (anchors == null) {
                    anchors = new ArrayList<Slot>();
                    retainedChainBySink.put(slot.candidate.sinkKey, anchors);
                }
                anchors.add(slot);
            }
        }
        for (Map.Entry<String, List<Slot>> entry : bareBySink.entrySet()) {
            List<Slot> group = entry.getValue();
            List<Slot> anchors = retainedChainBySink.get(entry.getKey());
            if (anchors != null && !anchors.isEmpty()) {
                // 同 sink 已有带链的保留行：没有链信息的行只要不更强，就不带来任何新东西
                Slot anchor = strongest(anchors);
                for (Slot bare : group) {
                    if (notStronger(bare, anchor)) {
                        fold(bare, Reason.FOLD_NO_CHAIN_INFO, anchor, stats, events);
                        raiseSeverityFloor(anchor, bare.candidate.severity);
                    } else {
                        keep(bare, Reason.KEPT_STRONGER, stats, events);
                    }
                }
            } else {
                Slot best = strongest(group);
                best.decision = Decision.keep(Reason.RETAINED_STRONGEST);
                raiseSeverityFloor(best, best.candidate.severity);
                for (Slot other : group) {
                    if (other == best) {
                        continue;
                    }
                    if (notStronger(other, best)) {
                        fold(other, Reason.FOLD_NO_CHAIN_INFO, best, stats, events);
                        raiseSeverityFloor(best, other.candidate.severity);
                    } else {
                        keep(other, Reason.KEPT_STRONGER, stats, events);
                    }
                }
            }
        }

        // 3) 跨通道：上游通道已在同 sink 保留的，本通道同行/更弱行折叠进去
        if (!upstreamIndex.isEmpty()) {
            for (Slot slot : slots) {
                if (!slot.retained || slot.candidate.sinkKey == null) {
                    continue;
                }
                List<Entry> entries = upstreamIndex.entries(slot.candidate.sinkKey);
                if (entries.isEmpty()) {
                    continue;
                }
                Entry anchor = strongestEntry(entries);
                boolean chainCovered = slot.candidate.chainKey == null
                        || containsChain(entries, slot.candidate.chainKey);
                if (!chainCovered) {
                    keep(slot, Reason.KEPT_CHAIN_DIFFERS, stats, events);
                } else if (notStronger(slot, anchor)) {
                    fold(slot, Reason.FOLD_CROSS_CHANNEL, anchor.getRuleCode(), stats, events);
                } else {
                    keep(slot, Reason.KEPT_STRONGER, stats, events);
                }
            }
        }

        // 4) 汇总：默认判定 + 保留索引 + 通道内折叠目标
        Map<String, List<Entry>> index = new LinkedHashMap<String, List<Entry>>();
        List<RetainedRow> retainedRows = new ArrayList<RetainedRow>();
        IdentityHashMap<Object, Object> foldTargets = new IdentityHashMap<Object, Object>();
        for (Slot slot : slots) {
            if (slot.decision == null) {
                slot.decision = Decision.keep(Reason.RETAINED_STRONGEST);
            }
            if (slot.retained && slot.candidate.sinkKey != null) {
                List<Entry> entries = index.get(slot.candidate.sinkKey);
                if (entries == null) {
                    entries = new ArrayList<Entry>();
                    index.put(slot.candidate.sinkKey, entries);
                }
                entries.add(new Entry(slot.candidate.chainKey, slot.candidate.verdict,
                        slot.confidence, slot.candidate.ruleCode));
                retainedRows.add(new RetainedRow(items.get(slot.index), slot.candidate, slot.confidence));
            }
        }
        for (Slot slot : slots) {
            decisions.put(items.get(slot.index), slot.decision);
            if (slot.localTarget != null) {
                foldTargets.put(items.get(slot.index), items.get(slot.localTarget.index));
            }
        }
        events.flush(stats);
        return new ChannelPlan<T>(mode, channelName, decisions,
                index.isEmpty() ? RetainedIndex.empty() : new RetainedIndex(index), stats,
                foldTargets, retainedRows);
    }

    // ---------------------------------------------------------------- 落库

    /** 一行的落库动作（通道自己的落库逻辑、逐行 try/catch 与计数）：返回本行是否落成了漏洞行。 */
    @FunctionalInterface
    public interface RowWriter<T> {
        boolean write(T item);
    }

    /** {@link #persistAll} 的执行记录。 */
    public static final class FoldExecution<T> {
        private final Set<T> landed = Collections.newSetFromMap(new IdentityHashMap<T, Boolean>());
        private int written;
        private int dropped;
        private int fallbacks;

        /** 该行是否在本通道落成了漏洞行。 */
        public boolean landed(T item) {
            return item != null && landed.contains(item);
        }

        void markLanded(T item) {
            landed.add(item);
        }

        /** 实际调用落库的行数（含回退落库的被折叠行）。 */
        public int getWritten() {
            return written;
        }

        /** 因保留行已落库而不再落库的行数。 */
        public int getDropped() {
            return dropped;
        }

        /** 保留行没落成、回退为各自落库的行数（大于 0 说明保留行落库失败过）。 */
        public int getFallbacks() {
            return fallbacks;
        }
    }

    /**
     * 折叠感知的落库循环。被折叠的行只有在「保留行确实落成了漏洞行」之后才丢弃：
     * <ul>
     *   <li>保留行排在前面的：它已落成 → 丢弃；它没落成（逐行 try/catch 吞掉的异常）→ 这一行照常落库；</li>
     *   <li>保留行排在后面的：先挂起等它的结果，结果同上；</li>
     *   <li>循环被中止（保留行还没轮到）：挂起的行在 finally 里照常落库。</li>
     * </ul>
     * 落库顺序与输入一致；{@code on} 以外的模式等价于逐行调用 {@code writer}。
     * {@code writer} 抛出的异常照旧向外传播（与接入前逐行落库被中止同语义），不会因此丢掉任何一行。
     */
    public static <T> FoldExecution<T> persistAll(ChannelPlan<T> plan, Iterable<T> items, RowWriter<T> writer) {
        if (plan == null || items == null || writer == null) {
            return new FoldExecution<T>();
        }
        FoldLoop<T> loop = new FoldLoop<T>(plan, writer);
        loop.run(items);
        if (loop.execution.fallbacks > 0) {
            log.warn("[SAST-SINK-DEDUP] 保留行落库未成功，{} 条已折叠的行回退为各自落库 channel={}",
                    loop.execution.fallbacks, plan.channel);
        }
        return loop.execution;
    }

    /** 一次落库循环的状态。 */
    private static final class FoldLoop<T> {
        private final ChannelPlan<T> plan;
        private final RowWriter<T> writer;
        private final FoldExecution<T> execution = new FoldExecution<T>();
        /** 已调用过落库的行（不论成败）。 */
        private final Set<T> attempted = Collections.newSetFromMap(new IdentityHashMap<T, Boolean>());
        /** 自身被上游通道的保留行覆盖的行（跨通道折叠）。 */
        private final Set<T> upstreamCovered = Collections.newSetFromMap(new IdentityHashMap<T, Boolean>());
        /** 保留行 → 折叠进它、还在等它结果的行（保持输入顺序）。 */
        private final Map<T, List<T>> waiting = new IdentityHashMap<T, List<T>>();

        FoldLoop(ChannelPlan<T> plan, RowWriter<T> writer) {
            this.plan = plan;
            this.writer = writer;
        }

        void run(Iterable<T> items) {
            try {
                for (T item : items) {
                    if (item == null) {
                        continue;
                    }
                    if (plan.fold(item)) {
                        if (skipOrDefer(item)) {
                            continue;
                        }
                        execution.fallbacks++;
                    }
                    write(item);
                    resolveWaiting(item);
                }
            } finally {
                // 循环被中止时，还挂着等保留结果的被折叠行：其保留行没有轮到，必须照常落库
                for (List<T> pending : waiting.values()) {
                    for (T item : pending) {
                        if (!attempted.contains(item)) {
                            try {
                                write(item);
                                execution.fallbacks++;
                            } catch (RuntimeException fallbackError) {
                                log.warn("[SAST-SINK-DEDUP] 中止后的回退落库失败 channel={} reason={}",
                                        plan.channel, fallbackError.getMessage());
                            }
                        }
                    }
                }
            }
        }

        /** @return true = 这一行已被覆盖（不落库）或已挂起等保留行的结果 */
        private boolean skipOrDefer(T item) {
            T target = plan.localTarget(item);
            if (target == null) {
                // 跨通道折叠：上游保留行已落库（下游拿到的索引只含落库成功的行）
                execution.dropped++;
                attempted.add(item);
                upstreamCovered.add(item);
                resolveWaiting(item);
                return true;
            }
            if (!attempted.contains(target)) {
                waitingList(target).add(item);
                return true;
            }
            if (covered(target)) {
                execution.dropped++;
                return true;
            }
            return false;
        }

        private boolean covered(T item) {
            return execution.landed(item) || upstreamCovered.contains(item);
        }

        private List<T> waitingList(T target) {
            List<T> pending = waiting.get(target);
            if (pending == null) {
                pending = new ArrayList<T>();
                waiting.put(target, pending);
            }
            return pending;
        }

        private void write(T item) {
            boolean rowLanded;
            try {
                rowLanded = writer.write(item);
            } finally {
                attempted.add(item);
            }
            execution.written++;
            if (rowLanded) {
                execution.markLanded(item);
            }
        }

        /** 该行刚落过库（或被上游覆盖）：等它结果的被折叠行，按它是否被覆盖决定丢弃或回退落库。 */
        private void resolveWaiting(T item) {
            List<T> pending = waiting.get(item);
            if (pending == null) {
                return;
            }
            if (covered(item)) {
                execution.dropped += pending.size();
                waiting.remove(item);
                return;
            }
            // 逐个出队再落库：中途抛出时，其余的仍留在 waiting 里由 finally 兜底
            while (!pending.isEmpty()) {
                write(pending.remove(0));
                execution.fallbacks++;
            }
            waiting.remove(item);
        }
    }

    private static final class Slot {
        private final int index;
        private final Candidate candidate;
        private final int verdictRank;
        private final double confidence;
        private final int severityRank;
        private final long numericRuleId;
        private boolean retained = true;
        private Decision decision;
        /** 通道内折叠的目标保留行；跨通道折叠与未折叠的行 为 null。 */
        private Slot localTarget;

        Slot(int index, Candidate candidate) {
            this.index = index;
            this.candidate = candidate;
            this.verdictRank = verdictRank(candidate.verdict);
            this.confidence = persistedConfidence(candidate.verdict, candidate.confidence);
            this.severityRank = severityRank(candidate.severity);
            this.numericRuleId = trailingNumber(candidate.ruleCode);
        }
    }

    /** 判定 &gt; 置信度 &gt; 严重度 &gt; ruleId 升序 &gt; 输入顺序：返回的是「最强」的那条。 */
    private static final Comparator<Slot> STRONGEST_FIRST = new Comparator<Slot>() {
        @Override
        public int compare(Slot left, Slot right) {
            int cmp = Integer.compare(right.verdictRank, left.verdictRank);
            if (cmp != 0) {
                return cmp;
            }
            cmp = Double.compare(right.confidence, left.confidence);
            if (cmp != 0) {
                return cmp;
            }
            cmp = Integer.compare(right.severityRank, left.severityRank);
            if (cmp != 0) {
                return cmp;
            }
            cmp = Long.compare(left.numericRuleId, right.numericRuleId);
            if (cmp != 0) {
                return cmp;
            }
            cmp = left.candidate.ruleCode.compareTo(right.candidate.ruleCode);
            if (cmp != 0) {
                return cmp;
            }
            return Integer.compare(left.index, right.index);
        }
    };

    private static Slot strongest(List<Slot> slots) {
        Slot best = slots.get(0);
        for (Slot slot : slots) {
            if (STRONGEST_FIRST.compare(slot, best) < 0) {
                best = slot;
            }
        }
        return best;
    }

    private static Entry strongestEntry(List<Entry> entries) {
        Entry best = entries.get(0);
        for (Entry entry : entries) {
            int cmp = Integer.compare(verdictRank(entry.verdict), verdictRank(best.verdict));
            if (cmp > 0 || (cmp == 0 && entry.confidence > best.confidence + CONFIDENCE_EPSILON)) {
                best = entry;
            }
        }
        return best;
    }

    /** F3：candidate 的判定与置信度都不高于 anchor。 */
    private static boolean notStronger(Slot candidate, Slot anchor) {
        if (candidate.verdictRank != anchor.verdictRank) {
            return candidate.verdictRank < anchor.verdictRank;
        }
        return candidate.confidence <= anchor.confidence + CONFIDENCE_EPSILON;
    }

    private static boolean notStronger(Slot candidate, Entry anchor) {
        int anchorRank = verdictRank(anchor.verdict);
        if (candidate.verdictRank != anchorRank) {
            return candidate.verdictRank < anchorRank;
        }
        return candidate.confidence <= anchor.confidence + CONFIDENCE_EPSILON;
    }

    private static boolean containsChain(List<Entry> entries, String chainKey) {
        for (Entry entry : entries) {
            if (chainKey.equals(entry.chainKey)) {
                return true;
            }
        }
        return false;
    }

    private static void fold(Slot slot, Reason reason, Slot target, Stats stats, EventLog events) {
        slot.retained = false;
        slot.localTarget = target;
        slot.decision = new Decision(true, reason, target.candidate.ruleCode, null);
        stats.record(reason);
        stats.foldedRule(slot.candidate.ruleCode);
        events.fold(slot, reason, target.candidate.ruleCode, target);
    }

    private static void fold(Slot slot, Reason reason, String targetRuleCode, Stats stats, EventLog events) {
        slot.retained = false;
        slot.decision = new Decision(true, reason, targetRuleCode, null);
        stats.record(reason);
        stats.foldedRule(slot.candidate.ruleCode);
        events.fold(slot, reason, targetRuleCode, null);
    }

    private static void keep(Slot slot, Reason reason, Stats stats, EventLog events) {
        slot.decision = Decision.keep(reason);
        stats.record(reason);
        events.kept(slot, reason);
    }

    /** 同链折叠时取强：保留行的严重度不低于等价类里任何一行。 */
    private static void raiseSeverityFloor(Slot retained, String foldedSeverity) {
        if (foldedSeverity == null) {
            return;
        }
        int foldedRank = severityRank(foldedSeverity);
        int currentRank = retained.decision.severityFloor != null
                ? severityRank(retained.decision.severityFloor) : retained.severityRank;
        if (foldedRank > currentRank) {
            retained.decision = new Decision(false, retained.decision.reason,
                    retained.decision.targetRuleCode, foldedSeverity);
        }
    }

    /**
     * 与落库同一口径的可信度（{@link ConfidenceScoreDefaults#applyBeforePersist}）：缺失取判定的
     * 静态刻度，再套判定上限。比较「谁更强」必须用落库后的值，否则 F3 会判错。
     */
    static double persistedConfidence(FindingVerdict verdict, Double confidence) {
        UnifiedFinding probe = new UnifiedFinding();
        probe.setProofStatus(verdict);
        probe.setConfidenceScore(confidence);
        ConfidenceScoreDefaults.applyBeforePersist(probe);
        Double value = probe.getConfidenceScore();
        return value != null ? value.doubleValue() : 0d;
    }

    /** 正向程度：PROVEN &gt; CANDIDATE &gt; INCONCLUSIVE &gt; 否定性判定。 */
    static int verdictRank(FindingVerdict verdict) {
        if (verdict == null) {
            return 0;
        }
        switch (verdict) {
            case PROVEN:
                return 3;
            case CANDIDATE:
                return 2;
            case INCONCLUSIVE:
                return 1;
            default:
                return 0;
        }
    }

    static int severityRank(String severity) {
        if (severity == null) {
            return -1;
        }
        switch (severity.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL":
                return 4;
            case "HIGH":
                return 3;
            case "MEDIUM":
                return 2;
            case "LOW":
                return 1;
            case "INFO":
                return 0;
            default:
                return -1;
        }
    }

    private static long trailingNumber(String ruleCode) {
        if (ruleCode == null || ruleCode.isEmpty()) {
            return Long.MAX_VALUE;
        }
        Matcher matcher = TRAILING_NUMBER.matcher(ruleCode);
        if (!matcher.matches()) {
            return Long.MAX_VALUE;
        }
        try {
            return Long.parseLong(matcher.group(1));
        } catch (NumberFormatException overflow) {
            return Long.MAX_VALUE;
        }
    }

    /** 逐条事件日志：shadow 全量 INFO（对拍依据），on 降为 DEBUG；超过上限只计数。 */
    private static final class EventLog {
        private final Mode mode;
        private final String channel;
        private int lines;

        EventLog(Mode mode, String channel) {
            this.mode = mode;
            this.channel = channel;
        }

        void fold(Slot slot, Reason reason, String targetRuleCode, Slot target) {
            if (!log.isDebugEnabled() && mode != Mode.SHADOW) {
                return;
            }
            if (mode == Mode.SHADOW) {
                if (lines >= MAX_EVENT_LOG_LINES) {
                    return;
                }
                lines++;
                log.info("[SAST-SINK-DEDUP][shadow] event=fold channel={} reason={} ruleCode={} type={} sinkKey={} "
                                + "chainKey={} verdict={} confidence={} into={} targetVerdict={} targetConfidence={} (未执行)",
                        channel, reason.label(), slot.candidate.ruleCode, slot.candidate.type,
                        slot.candidate.sinkKey, slot.candidate.chainKey, slot.candidate.verdict,
                        slot.confidence, targetRuleCode,
                        target != null ? target.candidate.verdict : null,
                        target != null ? Double.valueOf(target.confidence) : null);
            } else {
                log.debug("[SAST-SINK-DEDUP] event=fold channel={} reason={} ruleCode={} type={} sinkKey={} "
                                + "chainKey={} verdict={} confidence={} into={}",
                        channel, reason.label(), slot.candidate.ruleCode, slot.candidate.type,
                        slot.candidate.sinkKey, slot.candidate.chainKey, slot.candidate.verdict,
                        slot.confidence, targetRuleCode);
            }
        }

        void fold(Slot slot, Reason reason, String targetRuleCode) {
            fold(slot, reason, targetRuleCode, null);
        }

        void kept(Slot slot, Reason reason) {
            if (!log.isDebugEnabled() && mode != Mode.SHADOW) {
                return;
            }
            if (mode == Mode.SHADOW) {
                if (lines >= MAX_EVENT_LOG_LINES) {
                    return;
                }
                lines++;
                log.info("[SAST-SINK-DEDUP][shadow] event=kept channel={} reason={} ruleCode={} type={} sinkKey={} "
                                + "chainKey={} verdict={} confidence={} (同 sink 但不满足无损条件，照旧落行)",
                        channel, reason.label(), slot.candidate.ruleCode, slot.candidate.type,
                        slot.candidate.sinkKey, slot.candidate.chainKey, slot.candidate.verdict,
                        slot.confidence);
            } else {
                log.debug("[SAST-SINK-DEDUP] event=kept channel={} reason={} ruleCode={} type={} sinkKey={} "
                                + "chainKey={} verdict={} confidence={}",
                        channel, reason.label(), slot.candidate.ruleCode, slot.candidate.type,
                        slot.candidate.sinkKey, slot.candidate.chainKey, slot.candidate.verdict,
                        slot.confidence);
            }
        }

        void flush(Stats stats) {
            log.info("[SAST-SINK-DEDUP] channel={} mode={} items={} participating={} folded={} "
                            + "sameChain={} noChainInfo={} crossChannel={} keptChainDiffers={} keptStronger={} "
                            + "foldedByRule={}{}",
                    channel, mode, stats.items, stats.participating, stats.folded,
                    stats.count(Reason.FOLD_SAME_CHAIN), stats.count(Reason.FOLD_NO_CHAIN_INFO),
                    stats.count(Reason.FOLD_CROSS_CHANNEL), stats.count(Reason.KEPT_CHAIN_DIFFERS),
                    stats.count(Reason.KEPT_STRONGER), stats.getFoldedByRule(),
                    lines >= MAX_EVENT_LOG_LINES ? " (逐条日志已达上限，其余只计数)" : "");
        }
    }
}
