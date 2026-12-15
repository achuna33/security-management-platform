package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeCorpusDigester.Corpus;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeCorpusDigester.TrackBRow;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 语料双轨构建（方案 §4.1）：巡检证据 ref 清洗、垃圾行过滤、控制面行、前缀轮转与预算；
 * 缺陷行的定向加载、代表路径补取、同组去重、摘要字段配额；提示词规则与语料签名。
 */
class KnowledgeCorpusDigesterTest {

    // ── 轨道 A：证据 ref ───────────────────────────────────────

    @Test
    void fileRefsKeepOnlyFileShapedRefs() {
        String refs = "["
                + "{\"ref\":\"WebMvcConfig.java:32-34\"},"
                + "{\"ref\":\"run_sast_rules(result=7)\"},"
                + "{\"ref\":\"src/main/java/com/acme/WebMvcConfig.java:60→src/main/java/com/acme/RoleGateInterceptor.java:76\"},"
                + "{\"ref\":\"src/a/A.java:30 / src/b/B.java:65-68\"},"
                + "{\"ref\":\"WebMvcConfig.java:32-34 注册 LoginTokenInterceptor 覆盖 /api/**\"},"
                + "{\"ref\":\"search_security_config(interceptor)\"},"
                + "{\"ref\":\"WebMvcConfig.java:32-34\"},"
                + "{\"ref\":\"LoginTokenInterceptor.java#preHandle:50\"},"
                + "{\"ref\":\"org.springframework.Security\"}]";
        assertEquals(Arrays.asList(
                        "WebMvcConfig.java:32-34",
                        "src/main/java/com/acme/WebMvcConfig.java:60",
                        "src/a/A.java:30",
                        "LoginTokenInterceptor.java:50"),
                KnowledgeCorpusDigester.fileRefs(refs));
    }

    @Test
    void fileRefsCapAtSixAndTolerateBrokenJson() {
        List<String> many = new ArrayList<String>();
        for (int i = 0; i < 9; i++) {
            many.add("{\"ref\":\"src/F" + i + ".java:" + (i + 1) + "\"}");
        }
        assertEquals(6, KnowledgeCorpusDigester.fileRefs(many.toString()).size());
        assertTrue(KnowledgeCorpusDigester.fileRefs("not-json").isEmpty());
        assertTrue(KnowledgeCorpusDigester.fileRefs(null).isEmpty());
        assertTrue(KnowledgeCorpusDigester.fileRefs("[{\"note\":\"no ref key\"}]").isEmpty());
    }

    // ── 轨道 A：行过滤与行格式 ─────────────────────────────────

    @Test
    void keepPatrolRowDropsGarbageRows() {
        EntryPatrolResult projectLevel = patrol(1L, null, "(project)", "WebMvcConfig", "rejected");
        projectLevel.setAuthzDetail("");
        assertFalse(KnowledgeCorpusDigester.keepPatrolRow(projectLevel), "route 为空且 file_path 为 (project)");

        EntryPatrolResult rejectedNoClass = patrol(2L, null, "src/A.java", null, "rejected");
        rejectedNoClass.setAuthzDetail("无入口");
        assertFalse(KnowledgeCorpusDigester.keepPatrolRow(rejectedNoClass), "rejected 且无路由、无类名");

        EntryPatrolResult rejectedWithClass = patrol(3L, null, "src/A.java", "A", "rejected");
        rejectedWithClass.setAuthzDetail("无入口");
        assertTrue(KnowledgeCorpusDigester.keepPatrolRow(rejectedWithClass));

        EntryPatrolResult blank = patrol(4L, "/api/x", "src/A.java", "A", "confirmed");
        blank.setAuthzDetail("");
        blank.setEvidenceRefsJson("[{\"ref\":\"run_sast_rules(1)\"}]");
        assertFalse(KnowledgeCorpusDigester.keepPatrolRow(blank), "authz_detail 为空且没有文件形态证据");

        EntryPatrolResult blankWithFileRef = patrol(5L, "/api/x", "src/A.java", "A", "confirmed");
        blankWithFileRef.setAuthzDetail("  ");
        blankWithFileRef.setEvidenceRefsJson("[{\"ref\":\"src/A.java:12\"}]");
        assertTrue(KnowledgeCorpusDigester.keepPatrolRow(blankWithFileRef));
    }

    @Test
    void controlPlaneRowRendersNoRouteAndGroupsSeparately() {
        EntryPatrolResult row = patrol(6L, "", "src/main/java/com/acme/config/WebMvcConfig.java",
                "WebMvcConfig", "confirmed");
        row.setMethodName("addInterceptors");
        row.setLineNumber(32);
        row.setFramework("control-plane");
        row.setCategory("INTERCEPTOR_REGISTRATION");
        row.setAuthzPresent("是");
        row.setControlEffective("未知");
        row.setOwnershipBinding("");
        row.setTakesExternalId(Boolean.FALSE);
        row.setWriteOperation(Boolean.TRUE);
        row.setAuthzDetail("WebMvcConfig.java:32-34 注册 LoginTokenInterceptor 覆盖 /api/**");
        row.setEvidenceRefsJson("[{\"ref\":\"src/main/java/com/acme/config/WebMvcConfig.java:32-34\"},"
                + "{\"ref\":\"run_sast_rules(2)\"}]");
        String line = KnowledgeCorpusDigester.trackARow(row);
        assertTrue(line.startsWith("- （无路由） | WebMvcConfig#addInterceptors:32 | 框架=control-plane"), line);
        assertTrue(line.contains("| 类目=INTERCEPTOR_REGISTRATION | 判定=confirmed | 鉴权存在=是 | 控制有效=未知"), line);
        assertTrue(line.contains("| 属主绑定=- | 外部ID=否 | 角色参数=- | 写操作=是"), line);
        assertTrue(line.contains("| 论证=WebMvcConfig.java:32-34 注册 LoginTokenInterceptor 覆盖 /api/**"), line);
        assertTrue(line.endsWith("| 证据=src/main/java/com/acme/config/WebMvcConfig.java:32-34"), line);
        assertEquals("控制面", KnowledgeCorpusDigester.patrolGroupKey(row));
    }

    @Test
    void patrolRowRendersRouteBooleansAndClipsArgument() {
        EntryPatrolResult row = patrol(7L, "/api/admin/orders/{id}", "src/A.java", "OrderController", "review");
        row.setHttpMethod("POST");
        row.setLineNumber(null);
        row.setAuthzPresent("true");
        row.setControlEffective("no");
        row.setOwnershipBinding("uid 来自 CurrentUserHolder");
        row.setTakesExternalId(Boolean.TRUE);
        row.setTakesRoleParam(Boolean.FALSE);
        row.setEvidenceRefsJson("[{\"ref\":\"src/A.java:60\"}]");
        row.setAuthzDetail(repeat("证", 300));
        String line = KnowledgeCorpusDigester.trackARow(row);
        assertTrue(line.startsWith("- POST /api/admin/orders/{id} | OrderController#handle:0 | 框架=springmvc"), line);
        assertTrue(line.contains("| 鉴权存在=是 | 控制有效=否 | 属主绑定=uid 来自 CurrentUserHolder"), line);
        assertTrue(line.contains("| 外部ID=是 | 角色参数=否 | 写操作=-"), line);
        assertTrue(line.contains("| 论证=" + repeat("证", 240) + "… | 证据=src/A.java:60"), line);
        assertEquals("/api/admin", KnowledgeCorpusDigester.patrolGroupKey(row));
        row.setRoute("/orders?page=1");
        assertEquals("/orders", KnowledgeCorpusDigester.patrolGroupKey(row));
    }

    // ── 轨道 A：前缀轮转与预算 ─────────────────────────────────

    @Test
    void trackARoundRobinsAcrossPrefixesAndMixesVerdicts() {
        List<EntryPatrolResult> rows = new ArrayList<EntryPatrolResult>();
        long id = 1;
        for (int prefix = 0; prefix < 6; prefix++) {
            for (int i = 0; i < 10; i++) {
                String verdict = i % 2 == 0 ? "confirmed" : "rejected";
                EntryPatrolResult row = patrol(id++, "/api/p" + prefix + "/items/" + i, "src/P" + prefix + ".java",
                        "P" + prefix + "Controller", verdict);
                row.setAuthzDetail(repeat("论", 60));
                rows.add(row);
            }
        }
        // 预算只放得下约 24 行：6 个前缀都要保留，同一前缀内 confirmed / rejected 交替
        KnowledgeCorpusDigester.TrackASelection selection =
                KnowledgeCorpusDigester.selectTrackA(KnowledgeCorpusDigester.prepareTrackA(rows), 9000);
        assertTrue(selection.picked.size() >= 18 && selection.picked.size() < rows.size(),
                "picked=" + selection.picked.size());
        assertTrue(selection.chars <= 9000);
        Map<String, List<String>> byPrefix = new HashMap<String, List<String>>();
        for (KnowledgeCorpusDigester.TrackARow picked : selection.picked) {
            String key = KnowledgeCorpusDigester.patrolGroupKey(picked.row);
            List<String> verdicts = byPrefix.get(key);
            if (verdicts == null) {
                verdicts = new ArrayList<String>();
                byPrefix.put(key, verdicts);
            }
            verdicts.add(picked.row.getVerdict());
        }
        assertEquals(6, byPrefix.size(), "6 个前缀都应保留：" + byPrefix.keySet());
        for (List<String> verdicts : byPrefix.values()) {
            assertEquals("confirmed", verdicts.get(0));
            assertEquals("rejected", verdicts.get(1));
        }
        // 各前缀取到的行数相差不超过 1
        int min = Integer.MAX_VALUE;
        int max = 0;
        for (List<String> verdicts : byPrefix.values()) {
            min = Math.min(min, verdicts.size());
            max = Math.max(max, verdicts.size());
        }
        assertTrue(max - min <= 1, "min=" + min + " max=" + max);
    }

    @Test
    void trackAKeepsSixtyPercentWhenBothTracksCompete() {
        KnowledgeCorpusDigester digester = new KnowledgeCorpusDigester(30000);
        List<EntryPatrolResult> patrol = new ArrayList<EntryPatrolResult>();
        for (int i = 0; i < 80; i++) {
            EntryPatrolResult row = patrol((long) (i + 1), "/api/a" + (i % 8) + "/x/" + i, "src/A.java", "A", "confirmed");
            row.setAuthzDetail(repeat("论", 500));
            patrol.add(row);
        }
        // 20 条缺陷各带四段满额字段（每段 180 字，合计逼近 600 字上限）：不加约束时缺陷轨道约 1.4 万字符
        List<VulnerabilityDTO> audited = new ArrayList<VulnerabilityDTO>();
        List<VulnerabilityAuditPath> paths = new ArrayList<VulnerabilityAuditPath>();
        for (int i = 1; i <= 20; i++) {
            audited.add(defect((long) i, 10));
            paths.add(path(100L + i, (long) i,
                    "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"" + repeat("污", 600)
                            + "\",\"sanitizer_evidence\":\"" + repeat("净", 600)
                            + "\",\"reaches_sink_evidence\":\"" + repeat("汇", 600)
                            + "\",\"propagation_path\":\"" + repeat("路", 600) + "\"}", null));
        }
        Map<Long, VulnerabilityAuditPath> noLookup = new HashMap<Long, VulnerabilityAuditPath>();

        Corpus both = digester.build(patrol, audited, paths, noLookup);
        assertTrue(both.getTrackBChars() <= 12000, "缺陷轨道最多占 40%：" + both.getTrackBChars());
        assertTrue(both.getTrackBChars() > 10000, "缺陷轨道保住大部分额度：" + both.getTrackBChars());
        assertTrue(both.getTrackAChars() >= 17000, "巡检轨道吃掉剩余预算：" + both.getTrackAChars());
        assertTrue(both.getTrackAChars() + both.getTrackBChars() <= 30000);

        // 只有缺陷轨道时可用满预算
        Corpus onlyB = digester.build(null, audited, paths, noLookup);
        assertTrue(onlyB.getTrackBChars() > 12000, "onlyB=" + onlyB.getTrackBChars());
        assertTrue(onlyB.getTrackBChars() <= 30000);
        assertEquals(0, onlyB.getTrackAChars());
    }

    // ── 提示词里的已沉淀知识 ─────────────────────────────────

    private static Corpus corpusWithOneDefect() {
        return new KnowledgeCorpusDigester(30000).build(null, Arrays.asList(defect(1L, 10)),
                Arrays.asList(path(1001L, 1L, "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"getParameter(name)\"}", null)),
                new HashMap<Long, VulnerabilityAuditPath>());
    }

    private static ProjectKnowledge distilled(long id, String title, String content) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setId(id);
        knowledge.setProjectId(7L);
        knowledge.setKind(ProjectKnowledge.Kind.ARCH_FACT);
        knowledge.setTitle(title);
        knowledge.setContent(content);
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setStatus(ProjectKnowledge.Status.ACTIVE);
        return knowledge;
    }

    @Test
    void promptListsDistilledKnowledgeAndAsksTheModelToPointBackToIt() {
        ProjectKnowledge seed = distilled(5L, "鉴权控制注册汇总", "制品内提取到鉴权控制注册 1 条");
        seed.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);

        String prompt = new KnowledgeCorpusDigester(30000).buildPrompt(7L, corpusWithOneDefect(),
                Arrays.asList(distilled(12L, "拦截器注册位置", "WebMvcConfig 在 /api/** 上注册三个拦截器"), seed));

        assertTrue(prompt.contains(KnowledgeCorpusDigester.PROMPT_RULE_6));
        assertTrue(prompt.contains("—— 已沉淀知识（1 条）——"), prompt);
        assertTrue(prompt.contains("- #12 拦截器注册位置：WebMvcConfig 在 /api/** 上注册三个拦截器"), prompt);
        assertTrue(prompt.contains("\"updateOf\""), prompt);
        // 汇总行由覆盖计算写入，不是蒸馏知识：不交给模型对照
        assertFalse(prompt.contains("#5 "));
    }

    @Test
    void promptOfAProjectWithoutDistilledKnowledgeStaysAsBefore() {
        Corpus corpus = corpusWithOneDefect();

        String prompt = new KnowledgeCorpusDigester(30000).buildPrompt(7L, corpus,
                Collections.<ProjectKnowledge>emptyList());

        assertEquals(new KnowledgeCorpusDigester(30000).buildPrompt(7L, corpus), prompt);
        assertFalse(prompt.contains("已沉淀知识"));
        assertFalse(prompt.contains("updateOf"));
    }

    @Test
    void distilledKnowledgeInThePromptIsCappedAndClipped() {
        List<ProjectKnowledge> many = new ArrayList<ProjectKnowledge>();
        StringBuilder longText = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            longText.append('字');
        }
        for (int i = 1; i <= 35; i++) {
            many.add(distilled(i, "事实" + i, longText.toString()));
        }

        String prompt = new KnowledgeCorpusDigester(30000).buildPrompt(7L, corpusWithOneDefect(), many);

        assertTrue(prompt.contains("—— 已沉淀知识（30 条）——"), prompt);
        assertFalse(prompt.contains("#31 "), prompt);
        int start = prompt.indexOf("- #1 事实1：");
        String firstLine = prompt.substring(start, prompt.indexOf('\n', start));
        // 正文截到 120 字，外加一个省略号
        assertEquals(120 + "…".length(), firstLine.length() - "- #1 事实1：".length(), firstLine);
    }

    // ── 轨道 B ────────────────────────────────────────────────

    @Test
    void trackBOnlyDefectsWithPathResults() {
        VulnerabilityAuditPath withResult = path(1001L, 1L, "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"request.getParameter(\\\"name\\\")\"}", null);
        VulnerabilityAuditPath blank = path(1002L, 2L, "   ", null);
        VulnerabilityAuditPath active = path(1003L, 3L, "{\"decision\":\"REJECTED\",\"sanitizer_evidence\":\"白名单\"}", null);
        Corpus corpus = new KnowledgeCorpusDigester(30000).build(
                null, Arrays.asList(defect(1L, 10), defect(2L, 20), defect(3L, 0)),
                Arrays.asList(withResult, blank, active), new HashMap<Long, VulnerabilityAuditPath>());
        assertEquals(2, corpus.getTrackBRowsUsed());
        assertEquals(2, corpus.getTrackBDefects());
        String first = corpus.getTrackBLines().get(0);
        assertTrue(first.startsWith("- #1 sqli | com/acme/A.java#a:10 | 判定：confirmed | 路径数=1 | 链上类: - | 论证: taint_source="), first);
        // 第 2 条缺陷没有带结果的路径行：行号缺失时省略行号
        assertTrue(corpus.getTrackBLines().get(1).startsWith("- #3 xss | com/acme/B.java#b | 判定：rejected | 路径数=1"), corpus.getTrackBLines().get(1));
    }

    @Test
    void derivedRowFetchesRepresentativeAndDedupesByDerivedFrom() {
        VulnerabilityAuditPath derivedA = path(1001L, 101L, "{\"derived\":true,\"conclusion\":\"confirmed\",\"note\":\"stub\"}", 900L);
        VulnerabilityAuditPath derivedB = path(1002L, 102L, "{\"derived\":true,\"conclusion\":\"confirmed\"}", 900L);
        VulnerabilityAuditPath root = path(1003L, 103L, "{\"decision\":\"CONFIRMED\",\"reaches_sink_evidence\":\"Statement.executeQuery\"}", null);
        List<VulnerabilityAuditPath> active = Arrays.asList(derivedA, derivedB, root);
        // 代表路径 900 不在这批缺陷自己的路径行里：调用方按 ID 补取（只跳一跳）
        assertEquals(new LinkedHashSet<Long>(Arrays.asList(900L)), KnowledgeCorpusDigester.missingRepresentativeIds(active));
        Map<Long, VulnerabilityAuditPath> byId = new HashMap<Long, VulnerabilityAuditPath>();
        VulnerabilityAuditPath representative = path(900L, 999L,
                "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\".getParameter(\\\"file\\\")\","
                        + "\"propagation_path\":\"a → b → c\"}", null);
        byId.put(900L, representative);
        List<TrackBRow> rows = KnowledgeCorpusDigester.buildTrackB(
                Arrays.asList(defect(101L, 1), defect(102L, 2), defect(103L, 3)), active, byId);
        assertEquals(3, rows.size());
        assertTrue(rows.get(0).line.endsWith("| 论证: taint_source=.getParameter(\"file\") ; propagation=a → b → c"), rows.get(0).line);
        assertFalse(rows.get(0).dedup);
        assertEquals("900", rows.get(0).groupKey);
        assertTrue(rows.get(1).line.endsWith("| 论证: 同组，论证见 #101"), rows.get(1).line);
        assertTrue(rows.get(1).dedup);
        assertTrue(rows.get(2).line.endsWith("| 论证: reaches_sink=Statement.executeQuery"), rows.get(2).line);
        assertEquals("1003", rows.get(2).groupKey);
    }

    @Test
    void missingRepresentativeLeavesDigestEmptyAndReportsIt() {
        VulnerabilityAuditPath derived = path(1001L, 101L, "{\"derived\":true,\"conclusion\":\"confirmed\"}", 900L);
        Corpus corpus = new KnowledgeCorpusDigester(30000).build(
                null, Arrays.asList(defect(101L, 1)), Arrays.asList(derived), new HashMap<Long, VulnerabilityAuditPath>());
        assertEquals(1, corpus.getTrackBRowsUsed());
        assertEquals(1, corpus.getRepresentativeMissing());
        assertTrue(corpus.getTrackBLines().get(0).endsWith("| 论证: "), corpus.getTrackBLines().get(0));
    }

    @Test
    void digestAppliesFieldQuotasWithinSixHundredChars() {
        String longText = repeat("污", 500);
        String answer = "{\"decision\":\"CONFIRMED\",\"taint_source_evidence\":\"" + longText + "\","
                + "\"sanitizer_evidence\":\"" + repeat("净", 400) + "\","
                + "\"reaches_sink_evidence\":\"" + repeat("汇", 300) + "\","
                + "\"propagation_path\":\"" + repeat("路", 300) + "\","
                + "\"call_stack_details\":[{\"className\":\"java.nio.file.Files\",\"methodName\":\"write\"}],"
                + "\"core_risk_file\":\"" + repeat("件", 300) + "\"}";
        String digest = KnowledgeCorpusDigester.digest(answer);
        assertTrue(digest.length() <= 600, "digest=" + digest.length());
        assertTrue(digest.startsWith("taint_source=" + repeat("污", 179) + "… ; sanitizer="), digest);
        // call_stack_details 是 JSON 数组，不进摘要正文
        assertFalse(digest.contains("call_stack"));
        assertFalse(digest.contains("java.nio.file.Files"));
        // 额度用不完时顺延给后面的字段：第二段拿满 180 字
        assertTrue(digest.contains("sanitizer=" + repeat("净", 179) + "…"), digest);
    }

    @Test
    void digestPutsReviewReasonFirstAndFallsBackForUnknownStructure() {
        String review = "{\"review_reason\":\"需要人工确认属主\", \"taint_source_evidence\":\"a\"}";
        assertTrue(KnowledgeCorpusDigester.digest(review).startsWith("review_reason=需要人工确认属主 ; taint_source=a"));
        // 结构不认识：回退为「判定码 + 逐路径结论」
        String legacy = "{\"decision\":\"REJECTED\",\"pathCount\":2,\"pathResults\":["
                + "{\"pathIndex\":0,\"status\":\"done\",\"aiAuditConclusion\":\"参数来自常量\"}]}";
        String fallback = KnowledgeCorpusDigester.digest(legacy);
        assertTrue(fallback.contains("条路径") && fallback.contains("参数来自常量"), fallback);
        assertTrue(fallback.length() <= 600);
        assertEquals("", KnowledgeCorpusDigester.digest(null));
        assertEquals("", KnowledgeCorpusDigester.digest("  "));
    }

    @Test
    void chainClassesExcludePlatformClassesAndCapAtEight() {
        String graph = "[{\"className\":\"java.nio.file.Files\",\"method\":\"write\"},"
                + "{\"className\":\"com.acme.A\",\"method\":\"a\"},"
                + "{\"nested\":{\"className\":\"com.acme.B\"}},"
                + "{\"className\":\"com.acme.A\"},"
                + "{\"className\":\"javax.servlet.http.HttpServletRequest\"},"
                + "{\"className\":\"com.acme.C\"}]";
        VulnerabilityAuditPath path = path(1L, 1L, "{}", null);
        path.setCallGraphJson(graph);
        assertEquals("com.acme.A, com.acme.B, com.acme.C", KnowledgeCorpusDigester.chainClasses(Arrays.asList(path)));

        List<VulnerabilityAuditPath> many = new ArrayList<VulnerabilityAuditPath>();
        StringBuilder all = new StringBuilder("[");
        for (int i = 0; i < 12; i++) {
            all.append(i == 0 ? "" : ",").append("{\"className\":\"com.acme.C").append(i).append("\"}");
        }
        VulnerabilityAuditPath twelve = path(2L, 1L, "{}", null);
        twelve.setCallGraphJson(all.append("]").toString());
        assertEquals(8, KnowledgeCorpusDigester.chainClasses(Arrays.asList(twelve)).split(", ").length);
        assertEquals("-", KnowledgeCorpusDigester.chainClasses(Arrays.asList(path(3L, 1L, "{}", null))));
    }

    @Test
    void fitTrackBCompressesRowsThenDropsOldest() {
        List<TrackBRow> rows = new ArrayList<TrackBRow>();
        for (int i = 0; i < 6; i++) {
            rows.add(new TrackBRow(defect((long) (i + 1), 0), "- #" + (i + 1) + " t | 论证: " + repeat("x", 800),
                    String.valueOf(i), false, true, new ArrayList<String>()));
        }
        List<String> fitted = KnowledgeCorpusDigester.fitTrackB(rows, 1000);
        assertTrue(chars(fitted) <= 1000, "chars=" + chars(fitted));
        // 先压缩单行摘要：保留行首的定位与判定
        assertTrue(fitted.get(0).startsWith("- #1 t | 论证: "), fitted.get(0));
        // 压到最短仍超预算：从最旧的行开始减少
        assertTrue(fitted.size() < 6, "rows=" + fitted.size());
    }

    // ── 提示词与签名 ───────────────────────────────────────────

    @Test
    void promptContainsRevisedRulesAndBothTracks() {
        List<EntryPatrolResult> patrol = Arrays.asList(patrol(1L, "/api/a/x", "src/A.java", "A", "confirmed"));
        Corpus corpus = new KnowledgeCorpusDigester(30000).build(
                patrol, Arrays.asList(defect(1L, 10)), Arrays.asList(path(11L, 1L, "{\"decision\":\"CONFIRMED\"}", null)),
                new HashMap<Long, VulnerabilityAuditPath>());
        String prompt = new KnowledgeCorpusDigester(30000).buildPrompt(235L, corpus);
        assertTrue(prompt.startsWith("你是项目知识蒸馏器。以下是同一项目的缺陷审计判定与入口巡检论证清单。"));
        assertTrue(prompt.contains(KnowledgeCorpusDigester.PROMPT_RULE_1));
        assertTrue(prompt.contains("file 填清单中给出的类全限定名或源文件路径，原样照抄，不得改写或编造"));
        assertTrue(prompt.contains(KnowledgeCorpusDigester.PROMPT_RULE_5));
        assertTrue(prompt.contains("「制品内不存在某机制」这类全局断言也不写入事实"));
        assertTrue(prompt.contains("禁止任何评价性表述"));
        // 清单里带着判定字段，模型会把它们转述成事实（真机验收时的存量行）：提示词要明说不要，更不能反过来索要
        assertTrue(prompt.contains("也不要转述清单里的判定"));
        assertFalse(prompt.contains("哪些控制已被论证有效"), "角色描述不应向模型索要有效性结论（知识只提供声明与位置）");
        assertFalse(prompt.contains("file:line 证据引用"), "旧规则 1 不应残留");
        assertTrue(prompt.contains("\n项目 ID：235\n\n—— 缺陷审计判定（1 条）——\n"));
        assertTrue(prompt.contains("\n\n—— 入口巡检论证（1 行）——\n- GET /api/a/x | A#handle:20"));
    }

    @Test
    void signatureCoversPatrolRowsPathsAndDefectIds() {
        List<EntryPatrolResult> patrol = Arrays.asList(patrol(1L, "/api/a/x", "src/A.java", "A", "confirmed"));
        VulnerabilityAuditPath path = path(11L, 1L, "{\"decision\":\"CONFIRMED\"}", null);
        path.setUpdatedAt(LocalDateTime.of(2026, 12, 13, 10, 0));
        KnowledgeCorpusDigester digester = new KnowledgeCorpusDigester(30000);
        Map<Long, VulnerabilityAuditPath> noLookup = new HashMap<Long, VulnerabilityAuditPath>();
        Corpus base = digester.build(patrol, Arrays.asList(defect(1L, 10)), Arrays.asList(path), noLookup);
        Corpus same = digester.build(patrol, Arrays.asList(defect(1L, 10)), Arrays.asList(path), noLookup);
        assertEquals(base.getSignature(), same.getSignature());

        path.setUpdatedAt(LocalDateTime.of(2026, 12, 13, 11, 0));
        Corpus reaudited = digester.build(patrol, Arrays.asList(defect(1L, 10)), Arrays.asList(path), noLookup);
        assertNotEquals(base.getSignature(), reaudited.getSignature(), "路径行重新审计后签名应变化");

        Corpus moreDefects = digester.build(patrol, Arrays.asList(defect(1L, 10), defect(2L, 20)),
                Arrays.asList(path), noLookup);
        assertNotEquals(base.getSignature(), moreDefects.getSignature(), "新增缺陷后签名应变化");

        Corpus morePatrol = digester.build(Arrays.asList(patrol.get(0), patrol(2L, "/api/b/y", "src/B.java", "B", "rejected")),
                Arrays.asList(defect(1L, 10)), Arrays.asList(path), noLookup);
        assertNotEquals(base.getSignature(), morePatrol.getSignature(), "新增巡检行后签名应变化");
        assertEquals(64, base.getSignature().length());
    }

    // ── 夹具 ──────────────────────────────────────────────────

    static EntryPatrolResult patrol(Long id, String route, String filePath, String className, String verdict) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setId(id);
        row.setProjectId(235L);
        row.setLogicalId(filePath + "#handle#20");
        row.setRoute(route);
        row.setFilePath(filePath);
        row.setClassName(className);
        row.setMethodName("handle");
        row.setLineNumber(20);
        row.setHttpMethod("GET");
        row.setFramework("springmvc");
        row.setCategory("BROKEN_ACCESS_CONTROL");
        row.setVerdict(verdict);
        row.setAuthzDetail("登录拦截器覆盖 /api/**");
        row.setCreatedAt(LocalDateTime.of(2026, 12, 12, 9, 0).plusSeconds(id));
        return row;
    }

    static VulnerabilityDTO defect(Long id, int line) {
        VulnerabilityDTO defect = new VulnerabilityDTO();
        defect.setId(id);
        defect.setProjectId(235L);
        defect.setType(id == 1L ? "sqli" : (id == 3L ? "xss" : "t"));
        defect.setFile("com/acme/" + (id == 3L ? "B" : "A") + ".java");
        defect.setMethodName(id == 3L ? "b" : "a");
        defect.setLine(line > 0 ? String.valueOf(line) : null);
        defect.setAiAuditConclusion(id == 3L ? "rejected" : "confirmed");
        return defect;
    }

    static VulnerabilityAuditPath path(Long id, Long vulnerabilityId, String aiAuditResult, Long derivedFrom) {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(id);
        path.setVulnerabilityId(vulnerabilityId);
        path.setProjectId(235L);
        path.setPathIndex(0);
        path.setPathKeyHash("h" + id);
        path.setStatus("done");
        path.setAiAuditResult(aiAuditResult);
        path.setDerivedFrom(derivedFrom);
        path.setUpdatedAt(LocalDateTime.of(2026, 12, 12, 8, 0).plusSeconds(id % 1000));
        return path;
    }

    static String repeat(String text, int times) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < times; i++) {
            sb.append(text);
        }
        return sb.toString();
    }

    private static int chars(List<String> lines) {
        int chars = 0;
        for (String line : lines) {
            chars += line.length() + 1;
        }
        return chars;
    }

}
