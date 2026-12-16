package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.node.NodeFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 7 个 worker 通道（JAVA_DEEP / GO_DEEP / PYTHON / NODE / PHP / CPP / CSHARP）接入无损折叠闸门的回归（TODO-249）。
 *
 * <p>各通道输入形态不同（finding 列表 / 规则结果行），但折叠语义必须完全一致，所以同一组场景逐通道跑一遍。
 * 断言对象是统一落库入口 {@code FindingEvidencePersistenceService.persist} 的调用序列与「是否落漏洞行」。</p>
 */
class WorkerChannelSinkDedupTest {

    private static final String RUN_ID = "run-fold";
    private static final String TYPE = "SSRF";
    private static final String FILE = "app/svc.ext";
    private static final int LINE = 50;
    private static final String[] CHAIN = {"entry.handle", "svc.call"};

    private final FindingEvidencePersistenceService evidenceService =
            mock(FindingEvidencePersistenceService.class);
    private final SastRuleService sastRuleService = mock(SastRuleService.class);
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final AtomicLong vulnerabilityIds = new AtomicLong(900L);

    /** 一次落库入口调用的摘要。 */
    private static final class Written {
        private final String ruleCode;
        private final boolean vulnerabilityRow;
        private final String severity;

        Written(UnifiedFinding finding, boolean vulnerabilityRow) {
            this.ruleCode = finding.getRuleCode();
            this.vulnerabilityRow = vulnerabilityRow;
            this.severity = finding.getSeverity();
        }
    }

    /** 一个 worker 通道：把同一批 finding 按本通道的输入形态喂给它，返回通道自报的落库行数。 */
    private interface Channel {
        String name();

        int persist(List<UnifiedFinding> findings);
    }

    // ------------------------------------------------------------ 夹具

    private static UnifiedFinding finding(String ruleCode, FindingVerdict verdict, String severity,
                                          String... evidenceIds) {
        List<EvidenceStep> evidence = new ArrayList<EvidenceStep>();
        for (int i = 0; i < evidenceIds.length; i++) {
            evidence.add(EvidenceStep.builder()
                    .sequence(i)
                    .role(i == 0 ? "SOURCE" : i == evidenceIds.length - 1 ? "SINK" : "PROPAGATION")
                    .kind(i == 0 ? "SOURCE" : i == evidenceIds.length - 1 ? "SINK" : "PROPAGATION")
                    .logicalId(evidenceIds[i])
                    .file(FILE)
                    .line(LINE)
                    .methodName("m" + i)
                    .build());
        }
        return UnifiedFinding.builder()
                .ruleCode(ruleCode)
                .type(TYPE)
                .file(FILE)
                .line(LINE)
                .methodName("m")
                .severity(severity)
                .proofStatus(verdict)
                .evidence(evidence)
                .findingKey(ruleCode + ":" + FILE + ":" + LINE + ":" + Arrays.toString(evidenceIds))
                .build();
    }

    /** 同一 sink 上的两条同链命中：r-11 弱、r-12 强。 */
    private static UnifiedFinding weak() {
        return finding("r-11", FindingVerdict.CANDIDATE, "HIGH", CHAIN);
    }

    private static UnifiedFinding strong() {
        return finding("r-12", FindingVerdict.PROVEN, "HIGH", CHAIN);
    }

    /** JAVA_DEEP 通道吃的是规则结果行：由 finding 还原出等价的行。 */
    private static Map<String, Object> toRow(UnifiedFinding finding) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("findingKey", finding.getFindingKey());
        row.put("ruleCode", finding.getRuleCode());
        row.put("file", finding.getFile());
        row.put("line", finding.getLine());
        row.put("methodName", finding.getMethodName());
        row.put("type", finding.getType());
        row.put("severity", finding.getSeverity());
        row.put("proofStatus", finding.getProofStatus().name());
        List<Map<String, Object>> evidence = new ArrayList<Map<String, Object>>();
        for (EvidenceStep step : finding.getEvidence()) {
            Map<String, Object> item = new LinkedHashMap<String, Object>();
            item.put("sequence", step.getSequence());
            item.put("kind", step.getKind());
            item.put("role", step.getRole());
            item.put("logicalId", step.getLogicalId());
            item.put("file", step.getFile());
            item.put("line", step.getLine());
            item.put("methodName", step.getMethodName());
            evidence.add(item);
        }
        row.put("evidence", evidence);
        return row;
    }

    private static long ruleNumber(String ruleCode) {
        return Long.parseLong(ruleCode.substring(ruleCode.indexOf('-') + 1));
    }

    private AnalysisRequest request(String... allowedRuleCodes) {
        return AnalysisRequest.builder()
                .analysisRunId(RUN_ID).projectId(3L).taskId(4L)
                .ruleCodes(allowedRuleCodes.length == 0 ? null : Arrays.asList(allowedRuleCodes))
                .build();
    }

    private static AnalysisResult resultOf(List<UnifiedFinding> findings) {
        return AnalysisResult.builder()
                .analysisRunId(RUN_ID)
                .findings(new ArrayList<UnifiedFinding>(findings))
                .build();
    }

    private <S> Channel listChannel(String name, SastSinkDedupGate.Mode mode, S service,
                                    BiFunction<AnalysisRequest, AnalysisResult, Integer> persist) {
        ReflectionTestUtils.setField(service, "sinkDedupGate",
                mode != null ? SastSinkDedupGate.fixed(mode) : null);
        return new Channel() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public int persist(List<UnifiedFinding> findings) {
                return persist.apply(request(), resultOf(findings));
            }
        };
    }

    private JavaDeepFindingPersistenceService javaDeepService(SastSinkDedupGate.Mode mode) {
        JavaDeepFindingPersistenceService service =
                new JavaDeepFindingPersistenceService(sastRuleService, evidenceService);
        if (mode != null) {
            ReflectionTestUtils.setField(service, "sinkDedupGate", SastSinkDedupGate.fixed(mode));
        }
        return service;
    }

    private Channel javaDeepChannel(SastSinkDedupGate.Mode mode) {
        JavaDeepFindingPersistenceService service = javaDeepService(mode);
        return new Channel() {
            @Override
            public String name() {
                return "JAVA_DEEP";
            }

            @Override
            public int persist(List<UnifiedFinding> findings) {
                Map<Long, List<Map<String, Object>>> legacy = new LinkedHashMap<Long, List<Map<String, Object>>>();
                for (UnifiedFinding finding : findings) {
                    legacy.put(ruleNumber(finding.getRuleCode()), Collections.singletonList(toRow(finding)));
                }
                AnalysisResult result = AnalysisResult.builder()
                        .analysisRunId(RUN_ID)
                        .effectiveEngine(AnalysisEngineCodes.JAVA_DEEP)
                        .legacyRuleResults(legacy)
                        .build();
                return service.persist(request(), result);
            }
        };
    }

    private List<Channel> channels(SastSinkDedupGate.Mode mode) {
        NodeFindingPersistenceService node = new NodeFindingPersistenceService(evidenceService, objectMapper);
        PythonFindingPersistenceService python = new PythonFindingPersistenceService(evidenceService, objectMapper);
        CppFindingPersistenceService cpp = new CppFindingPersistenceService(evidenceService, objectMapper);
        CsharpFindingPersistenceService csharp = new CsharpFindingPersistenceService(evidenceService, objectMapper);
        PhpFindingPersistenceService php = new PhpFindingPersistenceService(evidenceService, objectMapper);
        GoDeepFindingPersistenceService go = new GoDeepFindingPersistenceService(evidenceService, objectMapper);
        return Arrays.<Channel>asList(
                listChannel("NODE", mode, node, (request, result) -> node.persist(request, result)),
                listChannel("PYTHON", mode, python, (request, result) -> python.persist(request, result)),
                listChannel("CPP", mode, cpp, (request, result) -> cpp.persist(request, result)),
                listChannel("CSHARP", mode, csharp, (request, result) -> csharp.persist(request, result)),
                listChannel("PHP", mode, php, (request, result) -> php.persist(request, result)),
                listChannel("GO_DEEP", mode, go, (request, result) -> go.persist(request, result)),
                javaDeepChannel(mode));
    }

    private Stream<DynamicTest> everyChannel(SastSinkDedupGate.Mode mode, String scenario,
                                             Consumer<Channel> assertions) {
        return channels(mode).stream().map(channel -> DynamicTest.dynamicTest(scenario + " · " + channel.name(), () -> {
            reset(evidenceService);
            when(evidenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean()))
                    .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
            assertions.accept(channel);
        }));
    }

    private List<Written> written() {
        ArgumentCaptor<UnifiedFinding> findings = ArgumentCaptor.forClass(UnifiedFinding.class);
        ArgumentCaptor<Boolean> vulnerabilityRows = ArgumentCaptor.forClass(Boolean.class);
        verify(evidenceService, atLeast(0)).persist(any(), findings.capture(), any(), vulnerabilityRows.capture());
        List<Written> result = new ArrayList<Written>();
        for (int i = 0; i < findings.getAllValues().size(); i++) {
            result.add(new Written(findings.getAllValues().get(i), vulnerabilityRows.getAllValues().get(i)));
        }
        return result;
    }

    private static List<String> ruleCodes(List<Written> written) {
        List<String> codes = new ArrayList<String>();
        for (Written item : written) {
            codes.add(item.ruleCode);
        }
        return codes;
    }

    // ------------------------------------------------------------ 逐通道一致的折叠语义

    @TestFactory
    Stream<DynamicTest> onModeKeepsOnlyTheStrongestHitOfTheSameChain() {
        return everyChannel(SastSinkDedupGate.Mode.ON, "同类型同链只落最强一条", channel -> {
            int saved = channel.persist(Arrays.asList(weak(), strong()));

            List<Written> written = written();
            assertEquals(Collections.singletonList("r-12"), ruleCodes(written), "弱的先到也不占位");
            assertEquals(1, saved);
            assertEquals(true, written.get(0).vulnerabilityRow);
        });
    }

    @TestFactory
    Stream<DynamicTest> evidenceOnlyRowIsNeverTheAnchor() {
        return everyChannel(SastSinkDedupGate.Mode.ON, "只落证据的行不当保留行", channel -> {
            UnifiedFinding negative = finding("r-11", FindingVerdict.NOT_REACHABLE, "HIGH", CHAIN);
            UnifiedFinding candidate = finding("r-12", FindingVerdict.CANDIDATE, "HIGH", CHAIN);

            int saved = channel.persist(Arrays.asList(negative, candidate));

            List<Written> written = written();
            assertEquals(Arrays.asList("r-11", "r-12"), ruleCodes(written));
            assertEquals(false, written.get(0).vulnerabilityRow, "否定判定照常只落证据");
            assertEquals(true, written.get(1).vulnerabilityRow, "同链的候选是这条链上唯一的漏洞行，必须落");
            assertEquals(2, saved);
        });
    }

    @TestFactory
    Stream<DynamicTest> differentChainsOfOneSinkAreBothLanded() {
        return everyChannel(SastSinkDedupGate.Mode.ON, "同 sink 不同链各落各的", channel -> {
            UnifiedFinding viaEntry = finding("r-11", FindingVerdict.PROVEN, "HIGH", CHAIN);
            UnifiedFinding viaJob = finding("r-12", FindingVerdict.PROVEN, "HIGH", "job.run", "svc.call");

            int saved = channel.persist(Arrays.asList(viaEntry, viaJob));

            assertEquals(Arrays.asList("r-11", "r-12"), ruleCodes(written()), "两条入口路径是两条链");
            assertEquals(2, saved);
        });
    }

    @TestFactory
    Stream<DynamicTest> retainedRowTakesTheHighestSeverityOfItsClass() {
        return everyChannel(SastSinkDedupGate.Mode.ON, "保留行严重度取等价类最高", channel -> {
            UnifiedFinding provenLow = finding("r-11", FindingVerdict.PROVEN, "LOW", CHAIN);
            UnifiedFinding candidateCritical = finding("r-12", FindingVerdict.CANDIDATE, "CRITICAL", CHAIN);

            channel.persist(Arrays.asList(provenLow, candidateCritical));

            List<Written> written = written();
            assertEquals(Collections.singletonList("r-11"), ruleCodes(written), "判定优先：PROVEN 压过 CANDIDATE");
            assertEquals("CRITICAL", written.get(0).severity, "折叠不降低展示等级");
        });
    }

    @TestFactory
    Stream<DynamicTest> offShadowAndMissingGateStillLandEveryHit() {
        List<SastSinkDedupGate.Mode> modes = new ArrayList<SastSinkDedupGate.Mode>(
                Arrays.asList(SastSinkDedupGate.Mode.OFF, SastSinkDedupGate.Mode.SHADOW, null));
        Stream<DynamicTest> tests = Stream.<DynamicTest>empty();
        for (SastSinkDedupGate.Mode mode : modes) {
            tests = Stream.concat(tests, everyChannel(mode,
                    "off/shadow/未装配 逐行落库（" + (mode != null ? mode.name() : "未装配") + "）", channel -> {
                        int saved = channel.persist(Arrays.asList(weak(), strong()));

                        assertEquals(Arrays.asList("r-11", "r-12"), ruleCodes(written()), "与接入前逐行一致");
                        assertEquals(2, saved);
                    }));
        }
        return tests;
    }

    // ------------------------------------------------------------ 保留行没落成时不丢行

    @TestFactory
    Stream<DynamicTest> foldedRowIsStillLandedWhenTheRetainedRowFailsToPersist() {
        return everyChannel(SastSinkDedupGate.Mode.ON, "保留行落库失败则被折叠行回退落库", channel -> {
            when(evidenceService.persist(any(),
                    argThat(finding -> finding != null && "r-12".equals(finding.getRuleCode())),
                    any(), anyBoolean()))
                    .thenThrow(new IllegalStateException("模拟数据库写失败"));

            int saved = channel.persist(Arrays.asList(weak(), strong()));

            // 保留行自己失败只影响它自己：弱的同链行照常落库，这个 sink 上仍然有漏洞行
            assertEquals(Arrays.asList("r-12", "r-11"), ruleCodes(written()));
            assertEquals(1, saved, "只有回退的那一行落成");
        });
    }

    @Test
    void loopAbortBeforeTheRetainedRowStillLandsRowsFoldedIntoIt() {
        // 保留行排在后面，循环在它之前被中止：等它的被折叠行必须落库，异常照旧抛出
        NodeFindingPersistenceService service =
                new NodeFindingPersistenceService(evidenceService, objectMapper);
        ReflectionTestUtils.setField(service, "sinkDedupGate", SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON));
        when(evidenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        UnifiedFinding foldedFirst = finding("r-11", FindingVerdict.CANDIDATE, "HIGH", CHAIN);
        // findingKey 留空 → applyDefaults 现算指纹 → 读类型时抛出，模拟「某一行在 try 之外把循环中止」
        UnifiedFinding broken = new UnifiedFinding() {
            @Override
            public String getType() {
                throw new IllegalStateException("默认值填充失败，循环中止");
            }
        };
        broken.setRuleCode("r-99");
        broken.setFile(FILE);
        broken.setLine(LINE);
        broken.setProofStatus(FindingVerdict.PROVEN);
        UnifiedFinding retainedLast = finding("r-12", FindingVerdict.PROVEN, "HIGH", CHAIN);

        assertThrows(IllegalStateException.class, () -> service.persist(request(),
                resultOf(Arrays.asList(foldedFirst, broken, retainedLast))));

        assertEquals(Arrays.asList("r-11"), ruleCodes(written()),
                "r-11 本会被折叠进 r-12，但 r-12 没轮到：r-11 必须落；r-12 与接入前一样不再处理");
    }

    // ------------------------------------------------------------ 各通道自己的跳过规则不变

    @Test
    void csharpRuleWhitelistStillAppliesAndWhitelistedRowIsNeverFoldedIntoASkippedOne() {
        CsharpFindingPersistenceService service =
                new CsharpFindingPersistenceService(evidenceService, objectMapper);
        ReflectionTestUtils.setField(service, "sinkDedupGate", SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON));
        when(evidenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        // 白名单外的 r-11（判定更强）不落库；白名单内的 r-12 不能被它吸收
        UnifiedFinding provenButNotAllowed = finding("r-11", FindingVerdict.PROVEN, "HIGH", CHAIN);
        UnifiedFinding candidateAllowed = finding("r-12", FindingVerdict.CANDIDATE, "HIGH", CHAIN);

        int saved = service.persist(request("r-12"), resultOf(Arrays.asList(provenButNotAllowed, candidateAllowed)));

        assertEquals(Collections.singletonList("r-12"), ruleCodes(written()));
        assertEquals(1, saved);
    }

    @Test
    void goDeepEvidenceOnlySwitchStillSkipsNegativeRows() {
        GoDeepFindingPersistenceService service =
                new GoDeepFindingPersistenceService(evidenceService, objectMapper);
        ReflectionTestUtils.setField(service, "sinkDedupGate", SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON));
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.FALSE);
        when(evidenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        UnifiedFinding negative = finding("r-11", FindingVerdict.SANITIZED, "HIGH", CHAIN);
        UnifiedFinding candidate = finding("r-12", FindingVerdict.CANDIDATE, "HIGH", CHAIN);

        int saved = service.persist(request(), resultOf(Arrays.asList(negative, candidate)));

        assertEquals(Collections.singletonList("r-12"), ruleCodes(written()), "负判定行照旧整行跳过");
        assertEquals(1, saved);
    }

    @Test
    void phpEvidenceOnlySwitchStillSkipsNegativeRows() {
        PhpFindingPersistenceService service =
                new PhpFindingPersistenceService(evidenceService, objectMapper);
        ReflectionTestUtils.setField(service, "sinkDedupGate", SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON));
        ReflectionTestUtils.setField(service, "evidenceOnlyVerdicts", Boolean.FALSE);
        when(evidenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        UnifiedFinding negative = finding("r-11", FindingVerdict.SANITIZED, "HIGH", CHAIN);
        UnifiedFinding candidate = finding("r-12", FindingVerdict.CANDIDATE, "HIGH", CHAIN);

        int attempts = service.persist(request(), resultOf(Arrays.asList(negative, candidate)));

        assertEquals(Collections.singletonList("r-12"), ruleCodes(written()), "负判定行照旧整行跳过");
        assertEquals(1, attempts);
    }
}
