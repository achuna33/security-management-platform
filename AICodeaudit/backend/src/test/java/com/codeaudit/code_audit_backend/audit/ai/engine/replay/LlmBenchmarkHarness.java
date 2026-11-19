package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.codeaudit.code_audit_backend.analysis.benchmark.BenchmarkMetrics;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * TODO-162/A4 · M0 四指标 harness（LLM 口径：GATEKEEPER vs PLAN_ROAM）。
 *
 * <p>预检结论（2026-10-23，基准方案 §5 注记）：glm-4.5 无字节级确定性，INV-A3 裁决为
 * <b>结构等价（结论级）</b>——本 harness 的 ×3 遍语义即"结论级稳定性验证"：3 遍结论
 * 全部采样的结构化结论一致才完成，不稳定或未决样本保留状态与台账，不取多数伪装完成。</p>
 *
 * <p>用法（经 {@code LlmBenchmarkHarnessTest} 驱动）：
 * record 模式真调 glm-4.5（Key 读 {@code config/llm-benchmark.key}，经
 * {@link BenchmarkReplayClient} 录制夹具）；replay 模式离线回放。产出
 * {@code outputs/benchmark/llm-benchmark-*.json}（bySource.LLM 契约 + 四指标 + G5 增量）。</p>
 */
public final class LlmBenchmarkHarness {

    static final String MODEL = "glm-4.5";
    static final String ENDPOINT = "https://open.bigmodel.cn/api/paas/v4/chat/completions";
    static final File KEY_FILE = new File("../config/llm-benchmark.key"); // 测试工作目录=backend/
    static final File SEEDS_DIR = new File("../eval/benchmark-seeds");
    static final File REALWORLD_DIR = new File("../eval/realworld-corpus"); // TODO-173
    static final File FRAMEWORKS_DIR = new File("../eval/java-frameworks-corpus"); // TODO-183
    static final File AUTHZ_LOGIC_DIR = new File("../eval/authz-logic-llm"); // TODO-191 PR-E
    static final File OUTPUT_DIR = new File("outputs/benchmark");

    /** 平台答案契约关键词表（对齐 AiAuditAnswerParser 的否定词判定语义）。 */
    private static final List<String> NEGATIVE_MARKERS = Arrays.asList(
            "不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "false positive", "not vulnerable",
            "no vulnerability", "is_vulnerable\": false", "is_vulnerable\":false", "isvulnerable\":\"false");

    private LlmBenchmarkHarness() {
    }

    // ------------------------------------------------------------------
    // 模式提示词（输出对齐平台答案契约：is_vulnerable / 漏洞明细 / fix_suggestions）
    // ------------------------------------------------------------------

    static String gatekeeperPrompt(JSONObject label, String code) {
        String claim = label.getString("title");
        return "你是代码审计守门人（GATEKEEPER）。静态引擎报告了以下候选缺陷，请复核其真实性。\n"
                + "候选缺陷：" + claim + "\n\n被审代码：\n```go\n" + code + "\n```\n"
                + "按以下 JSON 契约输出（不要输出其他内容）：\n"
                + "{\"is_vulnerable\": true|false, \"reason\": \"判定理由（60字内）\", "
                + "\"propagation_path\": \"若成立给出污点路径\", \"fix_suggestions\": [\"修复建议\"]}";
    }

    /**
     * TODO-173 realworld 语料专用守门人提示词。与 seeds 版的差异：
     * ① 围栏语言用真实 language（seeds 版历史写死 go——seeds60 夹具按请求哈希键控，
     *   改动其提示词字节会导致 480 夹具全部 miss，故 seeds 路径保持原样）；
     * ② safe 样本的候选声明取 {@code gatekeeperCandidate}（似是而非的错误候选）——
     *   safe 样本 title 带 "[safe]…非问题清单确认" 前缀，直接使用会向模型泄漏答案。
     */
    static String gatekeeperPromptRealworld(JSONObject label, String code) {
        String claim = label.getString("gatekeeperCandidate");
        if (claim == null || claim.trim().isEmpty()) {
            claim = label.getString("title");
        }
        String lang = label.getString("language");
        return "你是代码审计守门人（GATEKEEPER）。静态引擎报告了以下候选缺陷，请复核其真实性。\n"
                + "候选缺陷：" + claim + "\n\n被审代码：\n```" + lang + "\n" + code + "\n```\n"
                + "按以下 JSON 契约输出（不要输出其他内容）：\n"
                + "{\"is_vulnerable\": true|false, \"reason\": \"判定理由（60字内）\", "
                + "\"propagation_path\": \"若成立给出污点路径\", \"fix_suggestions\": [\"修复建议\"]}";
    }

    static String planRoamPrompt(String lang, String code) {
        return "你是代码审计员（自由巡检模式）。自由巡检以下" + lang + "代码，找出全部安全漏洞"
                + "（包括但不限于注入、越权、业务逻辑、加密误用、配置缺陷）。\n"
                + "```" + lang + "\n" + code + "\n```\n"
                + "按以下 JSON 契约输出（不要输出其他内容）：\n"
                + "{\"is_vulnerable\": true|false, \"findings\": [{\"type\": \"漏洞类型\", "
                + "\"location\": \"位置\", \"reason\": \"理由\"}], \"fix_suggestions\": [\"修复建议\"]}";
    }

    // ------------------------------------------------------------------
    // 判定（结论级）：is_vulnerable 语义 + 巡检锚点命中
    // ------------------------------------------------------------------

    /** 结论级判定：答案文本 → 是否判定存在漏洞（否定词表 + 显式 true/false 双路）。 */
    static boolean concludeVulnerable(String answer) {
        if (answer == null || answer.trim().isEmpty()) {
            return false;
        }
        String lower = answer.toLowerCase();
        String extracted = extractJsonBlock(answer);
        String target = extracted != null ? extracted : answer;
        // 显式 false 优先（防止"若未修复则…false positive…"类表述误判）
        if (target.contains("\"is_vulnerable\": false") || target.contains("\"is_vulnerable\":false")
                || target.contains("\"isVulnerable\": false") || target.contains("\"isVulnerable\":\"false\"")) {
            return false;
        }
        if (target.contains("\"is_vulnerable\": true") || target.contains("\"is_vulnerable\":true")
                || target.contains("\"isVulnerable\": true") || target.contains("\"isVulnerable\":\"true\"")) {
            return true;
        }
        for (String marker : NEGATIVE_MARKERS) {
            if (lower.contains(marker.toLowerCase())) {
                return false;
            }
        }
        return target.contains("漏洞") || target.contains("vulnerabilit");
    }

    /**
     * 巡检锚点命中：expectedFinding 的<b>代码标识符令牌</b>（dbQueryOrder/orderId 等）须全部
     * 出现于答案（标识符是代码级事实，措辞无关）；无标识符时回退关键词块包含。
     * 首版整串包含过严——模型用自己的措辞复述同一缺陷时全部 miss（M0 首录 2 例归因）。
     */
    static boolean anchorHit(String expectedFinding, String answer) {
        if (expectedFinding == null || expectedFinding.trim().isEmpty()) {
            return false;
        }
        String normAnswer = normalize(answer);
        java.util.List<String> identifiers = new ArrayList<String>();
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("[A-Za-z_][A-Za-z0-9_.$]{2,}")
                .matcher(expectedFinding);
        while (m.find()) {
            String id = m.group().toLowerCase().replaceAll("[.$]+$", "");
            if (id.length() >= 3 && !isStopIdentifier(id)) {
                identifiers.add(id);
            }
        }
        if (!identifiers.isEmpty()) {
            // 60% 多数命中：模型可能把个别标识符意译（user_id→"用户过滤"），
            // 但代码级事实（dbQueryOrder/orderId）应多数保留
            int hit = 0;
            for (String id : identifiers) {
                if (normAnswer.contains(id)) {
                    hit++;
                }
            }
            int required = Math.max(1, (int) Math.ceil(identifiers.size() * 0.6D));
            return hit >= required;
        }
        // 无标识符锚点：中文关键词块（≥2 字）任一命中即可
        for (String chunk : expectedFinding.split("[^\\u4e00-\\u9fa5A-Za-z0-9]+")) {
            if (chunk.length() >= 3 && normAnswer.contains(normalize(chunk))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isStopIdentifier(String id) {
        return id.equals("the") || id.equals("and") || id.equals("for") || id.equals("sql")
                || id.equals("api") || id.equals("id") || id.equals("url");
    }

    private static String normalize(String s) {
        return s == null ? "" : s.replaceAll("\\s+", "").toLowerCase();
    }

    private static String extractJsonBlock(String text) {
        int start = text.indexOf('{');
        int end = text.lastIndexOf('}');
        if (start >= 0 && end > start) {
            return text.substring(start, end + 1);
        }
        return null;
    }

    // ------------------------------------------------------------------
    // LLM 客户端（OpenAI 兼容直连；replay 由 BenchmarkReplayClient 包装接管）
    // ------------------------------------------------------------------

    static AuditLlmClient benchClient() throws Exception {
        if (!KEY_FILE.isFile()) {
            throw new IllegalStateException("缺少 " + KEY_FILE + "（record 模式必需；replay 模式不经此路径）");
        }
        final String apiKey = new String(Files.readAllBytes(KEY_FILE.toPath()), StandardCharsets.UTF_8).trim();
        return new AuditLlmClient() {
            @Override
            public LlmProtocol protocol() {
                return LlmProtocol.OPENAI_COMPATIBLE;
            }

            @Override
            public AuditLlmResult sendBlocking(AuditLlmRequest request,
                                               com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback callback) {
                try {
                    JSONObject body = new JSONObject();
                    body.put("model", request.getModel() != null ? request.getModel() : MODEL);
                    body.put("temperature", request.getTemperature() != null ? request.getTemperature() : 0.0D);
                    body.put("max_tokens", request.getMaxTokens() != null ? request.getMaxTokens() : 4096);
                    JSONArray messages = new JSONArray();
                    for (AuditLlmMessage m : request.getMessages()) {
                        JSONObject msg = new JSONObject();
                        msg.put("role", m.getRole());
                        msg.put("content", m.getContent());
                        messages.add(msg);
                    }
                    body.put("messages", messages);
                    HttpURLConnection conn = (HttpURLConnection) new URL(ENDPOINT).openConnection();
                    conn.setRequestMethod("POST");
                    conn.setConnectTimeout(15000);
                    conn.setReadTimeout(180000);
                    conn.setDoOutput(true);
                    conn.setRequestProperty("Content-Type", "application/json");
                    conn.setRequestProperty("Authorization", "Bearer " + apiKey);
                    try (OutputStream out = conn.getOutputStream()) {
                        out.write(body.toJSONString().getBytes(StandardCharsets.UTF_8));
                    }
                    int code = conn.getResponseCode();
                    InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
                    String text = new String(readAll(stream), StandardCharsets.UTF_8);
                    if (code >= 400) {
                        throw new IllegalStateException("LLM HTTP " + code + ": "
                                + text.substring(0, Math.min(200, text.length())));
                    }
                    JSONObject resp = JSONObject.parseObject(text);
                    JSONObject message = resp.getJSONArray("choices").getJSONObject(0).getJSONObject("message");
                    JSONObject usage = resp.getJSONObject("usage");
                    AuditLlmResult result = new AuditLlmResult();
                    result.setFullAnswer(message.getString("content") != null ? message.getString("content") : "");
                    result.setFullThinking(message.getString("reasoning_content") != null
                            ? message.getString("reasoning_content") : "");
                    result.setModel(body.getString("model"));
                    result.setFinishReason("stop");
                    if (usage != null) {
                        result.setPromptTokens(usage.getLong("prompt_tokens"));
                        result.setCompletionTokens(usage.getLong("completion_tokens"));
                    }
                    return result;
                } catch (Exception e) {
                    AuditLlmResult fail = new AuditLlmResult();
                    fail.setError(String.valueOf(e.getMessage()));
                    return fail;
                }
            }
        };
    }

    private static byte[] readAll(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = in.read(chunk)) > 0) {
            buffer.write(chunk, 0, n);
        }
        return buffer.toByteArray();
    }

    // ------------------------------------------------------------------
    // 主流程：seeds × modes × runs（结构化稳定性诊断，不是独立语义验收）
    // ------------------------------------------------------------------

    public static JSONObject run(AuditLlmClient client, int runs, Integer seedLimit, String[] languages)
            throws Exception {
        List<JSONObject> seeds = loadSeeds(languages);
        BenchmarkMetrics.ModeRun gatekeeper = new BenchmarkMetrics.ModeRun();
        gatekeeper.setMode("GATEKEEPER");
        BenchmarkMetrics.ModeRun planRoam = new BenchmarkMetrics.ModeRun();
        planRoam.setMode("PLAN_ROAM");
        List<String> varianceLog = new ArrayList<String>();

        JSONObject outcomes = auditSeeds(client, seeds, gatekeeper, planRoam, runs, seedLimit, varianceLog);

        BenchmarkMetrics.Summary gkSummary = BenchmarkMetrics.summarize(gatekeeper);
        BenchmarkMetrics.Summary roamSummary = BenchmarkMetrics.summarize(planRoam);

        Map<String, Object> root = new LinkedHashMap<String, Object>();
        root.put("schema", "llm-benchmark/1");
        root.put("mode", "llm-record-replay@v1");
        root.put("sampleVersion", "seeds60@glm-4.5");
        root.put("equivalence", "STRUCTURAL（结论级——2026-10-23 预检裁决，见基准方案 §5 注记）");
        root.put("seedCount", seeds.size());
        root.put("runs", runs);
        root.put("varianceSeeds", varianceLog);
        JSONObject byMode = new JSONObject(new LinkedHashMap<String, Object>());
        byMode.put("GATEKEEPER", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(gkSummary)));
        byMode.put("PLAN_ROAM", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(roamSummary)));
        byMode.put("recallDelta_G5", BenchmarkMetrics.recallDelta(roamSummary, gkSummary));
        root.put("modes", byMode);
        root.put("scope", buildScope());
        return LlmBenchmarkDiagnosticScoring.finish(root, selectedCount(seeds, seedLimit), gatekeeper, planRoam, outcomes);
    }

    private static Map<String, Object> buildScope() {
        Map<String, Object> scope = new LinkedHashMap<String, Object>();
        scope.put("declared", Boolean.TRUE);
        scope.put("displayStatus", "COMPLETE_SEEDS");
        scope.put("note", "LLM 双模式四指标（60 种子、结论级结构等价口径、glm-4.5）");
        return scope;
    }

    static JSONObject auditSeeds(AuditLlmClient client, List<JSONObject> seeds,
                                 BenchmarkMetrics.ModeRun gatekeeper, BenchmarkMetrics.ModeRun planRoam,
                                 int runs, Integer limit, List<String> varianceLog) {
        if (runs < 1 || limit != null && limit < 0) {
            throw new IllegalArgumentException("invalid sampling count or execution limit");
        }
        JSONObject outcomes = new JSONObject();
        outcomes.put("GATEKEEPER", new JSONArray());
        outcomes.put("PLAN_ROAM", new JSONArray());
        for (int index = 0; index < seeds.size(); index++) {
            JSONObject seed = seeds.get(index);
            if (index < selectedCount(seeds, limit)) {
                auditOneSeed(client, seed, gatekeeper, planRoam, runs, varianceLog, outcomes);
            } else {
                for (BenchmarkMetrics.ModeRun run : new BenchmarkMetrics.ModeRun[]{gatekeeper, planRoam}) {
                    JSONObject outcome = LlmBenchmarkDiagnosticScoring.aggregate(seed.getString("sampleId"), java.util.Collections.<JSONObject>emptyList());
                    outcome.put("disposition", "NOT_EXECUTED");
                    outcome.put("reasonCode", "EXECUTION_LIMIT");
                    appendSeed(run, seed, outcome, outcomes);
                }
            }
        }
        return outcomes;
    }

    private static int selectedCount(List<JSONObject> seeds, Integer limit) {
        return limit == null ? seeds.size() : Math.min(limit, seeds.size());
    }

    private static void auditOneSeed(AuditLlmClient client, JSONObject seed,
                                     BenchmarkMetrics.ModeRun gatekeeper, BenchmarkMetrics.ModeRun planRoam,
                                     int runs, List<String> varianceLog, JSONObject outcomes) {
        String sampleId = seed.getString("sampleId");
        String lang = seed.getString("language");
        // caseFile 存在 = realworld 语料（路径已由 loader 解析为相对 backend/ 工作目录）；
        // 否则走 seeds 原路径——seeds60 行为保持逐字节不变（夹具按请求哈希键控）
        File caseFile = seed.getString("caseFile") != null
                ? new File(seed.getString("caseFile"))
                : new File(SEEDS_DIR, lang + "/cases/" + seed.getString("entryFile"));
        String code;
        try {
            code = new String(Files.readAllBytes(caseFile.toPath()), StandardCharsets.UTF_8);
        } catch (java.io.IOException missingSource) {
            for (BenchmarkMetrics.ModeRun run : new BenchmarkMetrics.ModeRun[]{gatekeeper, planRoam}) {
                JSONObject outcome = LlmBenchmarkDiagnosticScoring.aggregate(sampleId, java.util.Collections.singletonList(
                        LlmBenchmarkDiagnosticScoring.unavailable("FAILED", "SOURCE_UNAVAILABLE")));
                appendSeed(run, seed, outcome, outcomes);
            }
            return;
        }
        boolean realworld = seed.getString("caseFile") != null;

        List<JSONObject> gkObservations = new ArrayList<JSONObject>();
        List<JSONObject> roamObservations = new ArrayList<JSONObject>();
        for (int i = 0; i < runs; i++) {
            if (realworld && Boolean.FALSE.equals(seed.getBoolean("vulnerable"))
                    && (seed.getString("gatekeeperCandidate") == null || seed.getString("gatekeeperCandidate").trim().isEmpty())) {
                gkObservations.add(LlmBenchmarkDiagnosticScoring.unavailable("FAILED", "CANDIDATE_UNAVAILABLE"));
                continue;
            }
            String gkPrompt = realworld ? gatekeeperPromptRealworld(seed, code) : gatekeeperPrompt(seed, code);
            AuditLlmResult gk = call(client, "GATEKEEPER", sampleId, i, gkPrompt);
            gkObservations.add(LlmBenchmarkDiagnosticScoring.observe(gk, seed.getString("expectedFinding"), true));
            addUsage(gatekeeper, gk);
        }
        for (int i = 0; i < runs; i++) {
            AuditLlmResult roam = call(client, "PLAN_ROAM", sampleId, i, planRoamPrompt(lang, code));
            roamObservations.add(LlmBenchmarkDiagnosticScoring.observe(roam, seed.getString("expectedFinding"), false));
            addUsage(planRoam, roam);
        }
        JSONObject gkOutcome = LlmBenchmarkDiagnosticScoring.aggregate(sampleId, gkObservations);
        JSONObject roamOutcome = LlmBenchmarkDiagnosticScoring.aggregate(sampleId, roamObservations);
        for (JSONObject outcome : new JSONObject[]{gkOutcome, roamOutcome}) {
            outcome.put("sourceSha256", LlmBenchmarkDiagnosticScoring.digest(code));
        }
        if ("REVIEW".equals(gkOutcome.getString("disposition"))) {
            varianceLog.add("GATEKEEPER/" + sampleId + ":UNRESOLVED_OR_UNSTABLE");
        }
        if ("REVIEW".equals(roamOutcome.getString("disposition"))) {
            varianceLog.add("PLAN_ROAM/" + sampleId + ":UNRESOLVED_OR_UNSTABLE");
        }
        appendSeed(gatekeeper, seed, gkOutcome, outcomes);
        appendSeed(planRoam, seed, roamOutcome, outcomes);
    }

    private static void addUsage(BenchmarkMetrics.ModeRun run, AuditLlmResult result) {
        if (result != null) {
            run.setTokensIn(run.getTokensIn() + (result.getPromptTokens() == null ? 0 : result.getPromptTokens()));
            run.setTokensOut(run.getTokensOut() + (result.getCompletionTokens() == null ? 0 : result.getCompletionTokens()));
        }
    }

    private static AuditLlmResult call(AuditLlmClient client, String mode, String sampleId, int run, String prompt) {
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        // 轮次标记：×3 采样时每遍须为独立请求（requestHash 含消息内容）——否则三遍命中
        // 同一夹具变成复读，结论级稳定性验证失效（M0 ×3 补录的设计修正）
        messages.add(AuditLlmMessage.user(prompt + "\n(采样轮次 " + (run + 1) + ")"));
        AuditLlmRequest request = AuditLlmRequest.builder()
                .messages(messages)
                .model(MODEL)
                .endpoint(ENDPOINT)
                .temperature(0.0D)
                .maxTokens(4096)
                .timeoutSeconds(180)
                .build();
        try {
            return client.sendBlocking(request, null);
        } catch (RuntimeException clientFailure) {
            AuditLlmResult failed = new AuditLlmResult();
            failed.setError("BENCHMARK_CLIENT_EXCEPTION");
            return failed;
        }
    }

    private static void appendSeed(BenchmarkMetrics.ModeRun run, JSONObject label, JSONObject outcome, JSONObject outcomes) {
        run.getSeedResults().add(LlmBenchmarkDiagnosticScoring.seed(label, outcome));
        outcomes.getJSONArray(run.getMode()).add(outcome);
    }

    static List<JSONObject> loadSeeds(String[] languages) throws Exception {
        List<JSONObject> out = new ArrayList<JSONObject>();
        for (String lang : languages) {
            File labels = new File(SEEDS_DIR, lang + "/labels.json");
            if (!labels.isFile()) {
                continue;
            }
            for (Object item : JSONArray.parseArray(
                    new String(Files.readAllBytes(labels.toPath()), StandardCharsets.UTF_8))) {
                JSONObject label = (JSONObject) item;
                if (Boolean.TRUE.equals(label.getBoolean("countsTowardMetrics"))) {
                    out.add(label);
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // TODO-173 realworld 语料（jimureport/lilishop）：标签映射 + 独立报告（双口径不混合）
    // ------------------------------------------------------------------

    /**
     * 加载 {@code eval/realworld-corpus} 全部项目目录的标注并映射为 harness 种子形态：
     * category ← harnessCategory（对齐四类口径）；beyondSastRules ⟺ harnessCategory != taint；
     * caseFile ← 项目目录/cases/entryFile（auditOneSeed 由此识别 realworld 并走专用提示词）。
     */
    static List<JSONObject> loadRealworldSeeds() throws Exception {
        List<JSONObject> out = new ArrayList<JSONObject>();
        File[] dirs = REALWORLD_DIR.listFiles();
        if (dirs == null) {
            return out;
        }
        Arrays.sort(dirs);
        for (File dir : dirs) {
            File labels = new File(dir, "labels.json");
            if (!dir.isDirectory() || !labels.isFile()) {
                continue;
            }
            for (Object item : JSONArray.parseArray(
                    new String(Files.readAllBytes(labels.toPath()), StandardCharsets.UTF_8))) {
                JSONObject label = (JSONObject) item;
                if (!Boolean.TRUE.equals(label.getBoolean("countsTowardMetrics"))) {
                    continue;
                }
                JSONObject mapped = new JSONObject(new LinkedHashMap<String, Object>());
                mapped.putAll(label);
                String harnessCategory = label.getString("harnessCategory");
                mapped.put("category", harnessCategory);
                mapped.put("beyondSastRules", !"taint".equals(harnessCategory));
                mapped.put("caseFile", new File(new File(dir, "cases"),
                        label.getString("entryFile")).getPath());
                out.add(mapped);
            }
        }
        return out;
    }

    /** realworld历史诊断：与seeds共用稳定性、未知及完整分母处理，报告独立产出。 */
    public static JSONObject runRealworld(AuditLlmClient client, int runs, Integer limit) throws Exception {
        return runRealworld(client, runs, limit, null);
    }

    /**
     * 带样本过滤的 realworld 主流程（增量补录用）：onlyFilter 非空时仅保留 sampleId 含该子串的样本
     * （如 "fixed-254"/"commons-text"）——已录样本不必重录（record 模式按哈希重录不复用）。
     */
    public static JSONObject runRealworld(AuditLlmClient client, int runs, Integer limit, String onlyFilter)
            throws Exception {
        List<JSONObject> seeds = loadRealworldSeeds();
        int unfilteredCount = seeds.size();
        if (onlyFilter != null && !onlyFilter.trim().isEmpty()) {
            List<JSONObject> filtered = new ArrayList<JSONObject>();
            for (JSONObject seed : seeds) {
                if (seed.getString("sampleId").contains(onlyFilter)) {
                    filtered.add(seed);
                }
            }
            seeds = filtered;
        }
        BenchmarkMetrics.ModeRun gatekeeper = new BenchmarkMetrics.ModeRun();
        gatekeeper.setMode("GATEKEEPER");
        BenchmarkMetrics.ModeRun planRoam = new BenchmarkMetrics.ModeRun();
        planRoam.setMode("PLAN_ROAM");
        List<String> varianceLog = new ArrayList<String>();

        JSONObject outcomes = auditSeeds(client, seeds, gatekeeper, planRoam, runs, limit, varianceLog);

        BenchmarkMetrics.Summary gkSummary = BenchmarkMetrics.summarize(gatekeeper);
        BenchmarkMetrics.Summary roamSummary = BenchmarkMetrics.summarize(planRoam);

        int vulnerableSeeds = 0;
        for (JSONObject seed : seeds) {
            if (Boolean.TRUE.equals(seed.getBoolean("vulnerable"))) {
                vulnerableSeeds++;
            }
        }
        Map<String, Object> root = new LinkedHashMap<String, Object>();
        root.put("schema", "llm-benchmark-realworld/1");
        root.put("unfilteredSeedCount", unfilteredCount);
        root.put("selectionFilter", onlyFilter);
        root.put("mode", "llm-record-replay@v1");
        root.put("corpus", "realworld（TODO-173：jimureport-2.1.3 反编译整文件 + lilishop 上游 commit 818b7cca）");
        root.put("sampleVersion", "realworld" + seeds.size() + "@" + MODEL);
        root.put("equivalence", "STRUCTURAL（结论级——2026-10-23 预检裁决，见基准方案 §5 注记）");
        root.put("seedCount", seeds.size());
        root.put("vulnerableSeeds", vulnerableSeeds);
        root.put("safeSeeds", seeds.size() - vulnerableSeeds);
        root.put("runs", runs);
        root.put("varianceSeeds", varianceLog);
        JSONObject byMode = new JSONObject(new LinkedHashMap<String, Object>());
        byMode.put("GATEKEEPER", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(gkSummary)));
        byMode.put("PLAN_ROAM", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(roamSummary)));
        byMode.put("recallDelta_G5", BenchmarkMetrics.recallDelta(roamSummary, gkSummary));
        root.put("modes", byMode);
        JSONObject byProject = new JSONObject(new LinkedHashMap<String, Object>());
        byProject.put("GATEKEEPER", projectBreakdown(seeds, gatekeeper));
        byProject.put("PLAN_ROAM", projectBreakdown(seeds, planRoam));
        root.put("byProject", byProject);
        root.put("scope", buildRealworldScope());
        return LlmBenchmarkDiagnosticScoring.finish(root, selectedCount(seeds, limit), gatekeeper, planRoam, outcomes);
    }

    /** 按项目聚合（seeds 与 ModeRun.seedResults 同序追加，按下标对齐）。 */
    private static JSONObject projectBreakdown(List<JSONObject> seeds, BenchmarkMetrics.ModeRun run) {
        Map<String, BenchmarkMetrics.ModeRun> acc = new LinkedHashMap<String, BenchmarkMetrics.ModeRun>();
        List<BenchmarkMetrics.SeedResult> results = run.getSeedResults();
        for (int i = 0; i < seeds.size() && i < results.size(); i++) {
            JSONObject seed = seeds.get(i);
            BenchmarkMetrics.SeedResult r = results.get(i);
            String project = seed.getString("project") != null ? seed.getString("project")
                    : (seed.getString("sampleId").startsWith("rw-jimureport-") ? "jimureport" : "lilishop");
            BenchmarkMetrics.ModeRun group = acc.get(project);
            if (group == null) {
                group = new BenchmarkMetrics.ModeRun();
                acc.put(project, group);
            }
            group.getSeedResults().add(r);
        }
        JSONObject out = new JSONObject(new LinkedHashMap<String, Object>());
        for (Map.Entry<String, BenchmarkMetrics.ModeRun> entry : acc.entrySet()) {
            BenchmarkMetrics.Summary summary = BenchmarkMetrics.summarize(entry.getValue());
            JSONObject group = new JSONObject();
            group.put("vulnSeeds", summary.getPositiveCases());
            group.put("safeSeeds", summary.getSafeCases());
            group.put("tp", summary.getTruePositiveCases());
            group.put("fn", summary.getFalseNegativeCases());
            group.put("fp", summary.getFalsePositiveCases());
            group.put("tn", summary.getTrueNegativeCases());
            group.put("unresolvedSafe", summary.getUnresolvedSafeCases());
            group.put("unlabeled", summary.getUnlabeledCases());
            group.put("dispositions", summary.getDispositions());
            group.put("overallRecall", summary.getOverallRecall());
            group.put("falsePositiveRate", summary.getFalsePositiveRate());
            out.put(entry.getKey(), group);
        }
        return out;
    }

    private static Map<String, Object> buildRealworldScope() {
        Map<String, Object> scope = new LinkedHashMap<String, Object>();
        scope.put("declared", Boolean.TRUE);
        scope.put("displayStatus", "COMPLETE_REALWORLD");
        scope.put("note", "LLM 双模式四指标·realworld 语料（TODO-173）——与 seeds60 合成语料分列不混合，"
                + "报告独立产出；GATEKEEPER safe 样本走 gatekeeperCandidate 错误候选（防标注泄漏）");
        return scope;
    }

    // ------------------------------------------------------------------
    // TODO-183 Java 多框架语料（java-frameworks-corpus）：第三条独立轨道
    // ------------------------------------------------------------------

    /**
     * 加载 {@code eval/java-frameworks-corpus} 标注并映射为 harness 种子形态：
     * project 字段承载框架名（jaxrs/struts2/...）进入 byFramework 聚合；
     * caseFile ← cases/entryFile（auditOneSeed 由此识别目录语料并走 realworld 专用
     * 提示词——safe 样本 gatekeeperCandidate 错误候选 + 真实 language 围栏）。
     */
    static List<JSONObject> loadJavaFrameworkSeeds() throws Exception {
        List<JSONObject> out = new ArrayList<JSONObject>();
        File labels = new File(FRAMEWORKS_DIR, "labels.json");
        if (!labels.isFile()) {
            return out;
        }
        for (Object item : JSONArray.parseArray(
                new String(Files.readAllBytes(labels.toPath()), StandardCharsets.UTF_8))) {
            JSONObject label = (JSONObject) item;
            if (!Boolean.TRUE.equals(label.getBoolean("countsTowardMetrics"))) {
                continue;
            }
            JSONObject mapped = new JSONObject(new LinkedHashMap<String, Object>());
            mapped.putAll(label);
            mapped.put("caseFile", new File(new File(FRAMEWORKS_DIR, "cases"),
                    label.getString("entryFile")).getPath());
            out.add(mapped);
        }
        return out;
    }

    /**
     * Java 多框架四指标主流程：与 realworld 的 runRealworld 同核（auditOneSeed/
     * 多数一致/variance），project 字段=框架名 → byFramework 聚合，报告独立产出
     * （与 seeds60/realworld 三分列不混合）。
     */
    public static JSONObject runJavaFrameworks(AuditLlmClient client, int runs, Integer limit)
            throws Exception {
        List<JSONObject> seeds = loadJavaFrameworkSeeds();
        BenchmarkMetrics.ModeRun gatekeeper = new BenchmarkMetrics.ModeRun();
        gatekeeper.setMode("GATEKEEPER");
        BenchmarkMetrics.ModeRun planRoam = new BenchmarkMetrics.ModeRun();
        planRoam.setMode("PLAN_ROAM");
        List<String> varianceLog = new ArrayList<String>();

        JSONObject outcomes = auditSeeds(client, seeds, gatekeeper, planRoam, runs, limit, varianceLog);

        BenchmarkMetrics.Summary gkSummary = BenchmarkMetrics.summarize(gatekeeper);
        BenchmarkMetrics.Summary roamSummary = BenchmarkMetrics.summarize(planRoam);

        int vulnerableSeeds = 0;
        for (JSONObject seed : seeds) {
            if (Boolean.TRUE.equals(seed.getBoolean("vulnerable"))) {
                vulnerableSeeds++;
            }
        }
        Map<String, Object> root = new LinkedHashMap<String, Object>();
        root.put("schema", "llm-benchmark-java-frameworks/1");
        root.put("mode", "llm-record-replay@v1");
        root.put("corpus", "java-frameworks（TODO-183：TODO-175~181 八框架+XML 配置形态，"
                + "与 SAST 门禁语料同源转制——类名/注释答案零泄漏）");
        root.put("sampleVersion", "java-frameworks" + seeds.size() + "@" + MODEL);
        root.put("equivalence", "STRUCTURAL（结论级——2026-10-23 预检裁决，见基准方案 §5 注记）");
        root.put("seedCount", seeds.size());
        root.put("vulnerableSeeds", vulnerableSeeds);
        root.put("safeSeeds", seeds.size() - vulnerableSeeds);
        root.put("runs", runs);
        root.put("varianceSeeds", varianceLog);
        JSONObject byMode = new JSONObject(new LinkedHashMap<String, Object>());
        byMode.put("GATEKEEPER", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(gkSummary)));
        byMode.put("PLAN_ROAM", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(roamSummary)));
        byMode.put("recallDelta_G5", BenchmarkMetrics.recallDelta(roamSummary, gkSummary));
        root.put("modes", byMode);
        JSONObject byFramework = new JSONObject(new LinkedHashMap<String, Object>());
        byFramework.put("GATEKEEPER", projectBreakdown(seeds, gatekeeper));
        byFramework.put("PLAN_ROAM", projectBreakdown(seeds, planRoam));
        root.put("byFramework", byFramework);
        Map<String, Object> scope = new LinkedHashMap<String, Object>();
        scope.put("declared", Boolean.TRUE);
        scope.put("displayStatus", "COMPLETE_JAVA_FRAMEWORKS");
        scope.put("note", "LLM 双模式四指标·Java 多框架语料（TODO-183）——衡量 AI 审计层对"
                + "JAX-RS/Struts2/web.xml Servlet/JSP/Netty/Vert.x/Solon/JFinal/Spring XML/"
                + "Dubbo XML 入口形态的判断；GATEKEEPER safe 样本走 gatekeeperCandidate"
                + "错误候选（防标注泄漏）");
        root.put("scope", scope);
        return LlmBenchmarkDiagnosticScoring.finish(root, selectedCount(seeds, limit), gatekeeper, planRoam, outcomes);
    }

    // ------------------------------------------------------------------
    // TODO-191 PR-E authz-logic 语料（authz-logic-llm）：第四条独立轨道
    // ------------------------------------------------------------------

    /**
     * 加载 {@code eval/authz-logic-llm} 标注：project 字段承载组名
     * （authz-bypass/idor/logic）进入 byGroup 聚合——本轨道独特维度；
     * caseFile ← cases/entryFile（auditOneSeed 走 realworld 专用提示词，
     * safe 样本 gatekeeperCandidate 错误候选 + 真实 language 围栏）。
     */
    static List<JSONObject> loadAuthzSeeds() throws Exception {
        List<JSONObject> out = new ArrayList<JSONObject>();
        File labels = new File(AUTHZ_LOGIC_DIR, "labels.json");
        if (!labels.isFile()) {
            return out;
        }
        for (Object item : JSONArray.parseArray(
                new String(Files.readAllBytes(labels.toPath()), StandardCharsets.UTF_8))) {
            JSONObject label = (JSONObject) item;
            if (!Boolean.TRUE.equals(label.getBoolean("countsTowardMetrics"))) {
                continue;
            }
            JSONObject mapped = new JSONObject(new LinkedHashMap<String, Object>());
            mapped.putAll(label);
            mapped.put("caseFile", new File(new File(AUTHZ_LOGIC_DIR, "cases"),
                    label.getString("entryFile")).getPath());
            out.add(mapped);
        }
        return out;
    }

    /**
     * authz-logic 四指标主流程：GATEKEEPER（复核候选）/PLAN_ROAM（自由巡检）双模式，
     * project=组名 → byGroup 聚合，G5 Δ 如实落档（负结果也落档）。
     */
    public static JSONObject runAuthz(AuditLlmClient client, int runs, Integer limit)
            throws Exception {
        List<JSONObject> seeds = loadAuthzSeeds();
        BenchmarkMetrics.ModeRun gatekeeper = new BenchmarkMetrics.ModeRun();
        gatekeeper.setMode("GATEKEEPER");
        BenchmarkMetrics.ModeRun planRoam = new BenchmarkMetrics.ModeRun();
        planRoam.setMode("PLAN_ROAM");
        List<String> varianceLog = new ArrayList<String>();

        JSONObject outcomes = auditSeeds(client, seeds, gatekeeper, planRoam, runs, limit, varianceLog);

        BenchmarkMetrics.Summary gkSummary = BenchmarkMetrics.summarize(gatekeeper);
        BenchmarkMetrics.Summary roamSummary = BenchmarkMetrics.summarize(planRoam);

        int vulnerableSeeds = 0;
        for (JSONObject seed : seeds) {
            if (Boolean.TRUE.equals(seed.getBoolean("vulnerable"))) {
                vulnerableSeeds++;
            }
        }
        Map<String, Object> root = new LinkedHashMap<String, Object>();
        root.put("schema", "llm-benchmark-authz/1");
        root.put("mode", "llm-record-replay@v1");
        root.put("corpus", "authz-logic（TODO-191 PR-E：TODO-190 SAST 门禁语料零泄漏转制，"
                + "缺失型控制类 3 组 × Java/Go）");
        root.put("sampleVersion", "authz-logic" + seeds.size() + "@" + MODEL);
        root.put("equivalence", "STRUCTURAL（结论级——同 seeds60 预检裁决）");
        root.put("seedCount", seeds.size());
        root.put("vulnerableSeeds", vulnerableSeeds);
        root.put("safeSeeds", seeds.size() - vulnerableSeeds);
        root.put("runs", runs);
        root.put("varianceSeeds", varianceLog);
        JSONObject byMode = new JSONObject(new LinkedHashMap<String, Object>());
        byMode.put("GATEKEEPER", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(gkSummary)));
        byMode.put("PLAN_ROAM", JSONObject.parseObject(com.alibaba.fastjson2.JSON.toJSONString(roamSummary)));
        byMode.put("recallDelta_G5", BenchmarkMetrics.recallDelta(roamSummary, gkSummary));
        root.put("modes", byMode);
        JSONObject byGroup = new JSONObject(new LinkedHashMap<String, Object>());
        byGroup.put("GATEKEEPER", projectBreakdown(seeds, gatekeeper));
        byGroup.put("PLAN_ROAM", projectBreakdown(seeds, planRoam));
        root.put("byGroup", byGroup);
        Map<String, Object> scope = new LinkedHashMap<String, Object>();
        scope.put("declared", Boolean.TRUE);
        scope.put("displayStatus", "COMPLETE_AUTHZ_LOGIC");
        scope.put("note", "LLM 双模式四指标·权限绕过/越权/逻辑漏洞语料（TODO-191）——"
                + "衡量 LLM 对缺失型控制漏洞的自主判断（G5 口径：自由巡检 − 守门人召回差，"
                + "负结果也落档）；与 SAST 行级门禁（authz-logic-stat golden）双口径互补");
        root.put("scope", scope);
        return LlmBenchmarkDiagnosticScoring.finish(root, selectedCount(seeds, limit), gatekeeper, planRoam, outcomes);
    }

    static void writeOutput(JSONObject report) throws Exception {
        writeOutput(report, "llm-benchmark");
    }

    static void writeOutput(JSONObject report, String prefix) throws Exception {
        OUTPUT_DIR.mkdirs();
        File out = new File(OUTPUT_DIR, prefix + "-" + System.currentTimeMillis() + ".json");
        Files.write(out.toPath(), report.toJSONString().getBytes(StandardCharsets.UTF_8));
        System.out.println("[llm-benchmark] report -> " + out.getAbsolutePath());
    }
}
