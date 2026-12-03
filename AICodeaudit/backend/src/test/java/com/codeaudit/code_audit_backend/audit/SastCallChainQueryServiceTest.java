package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.service.Neo4jService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.Transaction;
import org.neo4j.driver.TransactionConfig;
import org.neo4j.driver.TransactionWork;
import org.neo4j.driver.Value;
import org.neo4j.driver.types.Node;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SastCallChainQueryServiceTest {

    @Test
    void normalizeSinkPattern_stripsMethodArgsAndAppendsWildcard() {
        assertEquals("Runtime.getRuntime.*",
                SastCallChainQueryService.normalizeSinkPattern("Runtime.getRuntime().exec"));
    }

    @Test
    void deduplicateAndKeepDeepestRoots_prefersLongerCallerChain() {
        List<Map<String, Object>> raw = new ArrayList<Map<String, Object>>();
        raw.add(row("a->b", "A", "B"));
        raw.add(row("x->a->b", "X", "A", "B"));

        List<Map<String, Object>> kept = SastCallChainQueryService.deduplicateAndKeepDeepestRoots(raw);
        assertEquals(1, kept.size());
        assertEquals("x->a->b", kept.get(0).get("relationship"));
    }

    @Test
    void deduplicateAndKeepDeepestRoots_dropsSingleSinkWhenCallerPathExists() {
        List<Map<String, Object>> raw = new ArrayList<Map<String, Object>>();
        raw.add(row("a", "com.example.Sink.exec()V"));
        raw.add(row("x->a", "com.example.Controller.run()V", "com.example.Sink.exec()V"));

        List<Map<String, Object>> kept = SastCallChainQueryService.deduplicateAndKeepDeepestRoots(raw);

        assertEquals(1, kept.size());
        assertEquals("x->a", kept.get(0).get("relationship"));
    }

    @Test
    void deduplicateExactPathsKeepsSuffixPathForMapperCallerGraph() {
        List<Map<String, Object>> raw = new ArrayList<Map<String, Object>>();
        raw.add(row("a->b->c", "com.example.Controller.run()V",
                "com.example.Service.find()V", "com.example.UserMapper.find()V"));
        raw.add(row("b->c", "com.example.Service.find()V", "com.example.UserMapper.find()V"));
        raw.add(row("x->y", "com.example.Controller.run()V", "com.example.UserMapper.find()V"));
        raw.add(row("x->y", "com.example.Controller.run()V", "com.example.UserMapper.find()V"));

        List<Map<String, Object>> kept = SastCallChainQueryService.deduplicateExactPaths(raw);

        assertEquals(3, kept.size());
        assertEquals("a->b->c", kept.get(0).get("relationship"));
        assertEquals("b->c", kept.get(1).get("relationship"));
        assertEquals("x->y", kept.get(2).get("relationship"));
    }

    @Test
    void buildChainKey_usesLogicalIds() {
        Map<String, Object> row = row("a->b", "com.A.foo", "com.B.bar");
        assertEquals("com.A.foo->com.B.bar", SastCallChainQueryService.buildChainKey(row));
    }

    @Test
    void resolveSinkScanLimit_usesAtLeastFiftyAndHonorsHigherLimit() {
        assertEquals(50, SastCallChainQueryService.resolveSinkScanLimit(10));
        assertEquals(120, SastCallChainQueryService.resolveSinkScanLimit(120));
    }

    @Test
    void resolveEffectiveCallChainLimit_prefersPositiveRuleOverride() {
        assertEquals(250, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, 250));
        assertEquals(100, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, null));
        assertEquals(100, SastCallChainQueryService.resolveEffectiveCallChainLimit(100, 0));
        assertEquals(1, SastCallChainQueryService.resolveEffectiveCallChainLimit(0, null));
    }

    @Test
    void resolveAutoExpandMaxLimit_neverShrinksInitialLimit() {
        assertEquals(1000, SastCallChainQueryService.resolveAutoExpandMaxLimit(100, 1000));
        assertEquals(500, SastCallChainQueryService.resolveAutoExpandMaxLimit(500, 100));
        assertEquals(1, SastCallChainQueryService.resolveAutoExpandMaxLimit(0, 0));
    }

    @Test
    void nextExpandedLimit_doublesUntilConfiguredMax() {
        assertEquals(200, SastCallChainQueryService.nextExpandedLimit(100, 1000));
        assertEquals(1000, SastCallChainQueryService.nextExpandedLimit(800, 1000));
        assertEquals(1000, SastCallChainQueryService.nextExpandedLimit(1000, 1000));
        assertEquals(2, SastCallChainQueryService.nextExpandedLimit(0, 2));
    }

    @Test
    void unanalyzedCountIsZeroWhenTotalUnknownOrFullyScanned() {
        assertEquals(0, SastCallChainQueryResult.unanalyzedCount(-1L, 10));
        assertEquals(0, SastCallChainQueryResult.unanalyzedCount(10L, 10));
        assertEquals(40, SastCallChainQueryResult.unanalyzedCount(50L, 10));
    }

    @Test
    void truncatedResultExposesUnanalyzedSinkAndPathCounts() {
        SastCallChainQueryResult truncated = new SastCallChainQueryResult(
                java.util.Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 100, 100, 12, 50, 50);
        assertEquals(50, truncated.getAnalyzedSinkCount());
        assertEquals(30, truncated.getUnanalyzedSinkCount());
        assertEquals(100, truncated.getAnalyzedPathCount());
        assertEquals(20, truncated.getUnanalyzedPathCount());
        assertTrue(SastCallChainQueryService.hasAnotherSinkPage(50, 50));
        assertFalse(SastCallChainQueryService.hasAnotherSinkPage(12, 50));
    }

    @Test
    void resolveProbeQueryLimit_addsOneSentinelRow() {
        assertEquals(101L, SastCallChainQueryService.resolveProbeQueryLimit(100));
        assertEquals(2L, SastCallChainQueryService.resolveProbeQueryLimit(0));
    }

    @Test
    void variableLengthPaginationFlagsTimeoutWhenQueryBudgetExhausted() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        List<String> sinkKeys = new ArrayList<String>();
        for (int i = 0; i < 100; i++) {
            sinkKeys.add("com.example.Sink.s" + i);
        }
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    String cypher = invocation.getArgument(0);
                    if (cypher.contains("RETURN count(sink)")) {
                        return countResult(500L);
                    }
                    if (cypher.contains("AS sinkKey")) {
                        return sinkKeyResult(sinkKeys.toArray(new String[0]));
                    }
                    return resultWithRecords(new ArrayList<Record>());
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(100);
        properties.setCallChainAutoExpandMaxLimit(100);
        properties.setNeo4jQueryTimeoutSeconds(5);
        // 每次 now() 前进 6000ms：第一页扫完后（第 2 次 now()）即超过 5000ms 查询预算
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties) {
            private long clock;
            @Override
            long now() {
                clock += 6000L;
                return clock;
            }
        };

        SastCallChainQueryResult result = service.queryCallChainsDetailed(7, "com.example.Sink.*", null);

        assertTrue(result.isTruncated());
        assertTrue(result.isTimeoutTruncated());
        assertEquals(100, result.getAnalyzedSinkCount());
        assertEquals(400, result.getUnanalyzedSinkCount());
    }

    @Test
    void truncationFlagSeparatesTimeoutFromLimitTruncation() {
        SastCallChainQueryResult byLimit = new SastCallChainQueryResult(
                java.util.Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 100, 100, 12, 50, 50);
        SastCallChainQueryResult byTimeout = new SastCallChainQueryResult(
                java.util.Collections.<java.util.Map<String, Object>>emptyList(),
                true, 80L, 120, 100, 100, 12, 50, 50, true);

        assertFalse(byLimit.isTimeoutTruncated());
        assertTrue(byTimeout.isTimeoutTruncated());
        assertEquals("TAINT_QUERY_TRUNCATED",
                SastRuleNeo4jEngine.truncationWarningCode(byLimit));
        assertEquals("TAINT_QUERY_TIMEOUT",
                SastRuleNeo4jEngine.truncationWarningCode(byTimeout));
        assertTrue(SastRuleNeo4jEngine.truncationWarningMessage(byTimeout, 30)
                .contains("时间预算耗尽"));
        assertTrue(SastRuleNeo4jEngine.truncationWarningMessage(byLimit, 30)
                .contains("数量或深度上限"));
    }

    @Test
    void queryCallChainsDetailed_autoExpandsWhenProbeRowShowsMorePaths() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> {
                    TransactionWork<?> work = invocation.getArgument(0);
                    return work.execute(tx);
                });

        List<Long> queryLimits = new ArrayList<Long>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    String cypher = invocation.getArgument(0);
                    if (cypher.contains("RETURN count(sink)")) {
                        return countResult(1L);
                    }
                    Map<String, Object> params = invocation.getArgument(1);
                    if (cypher.contains("RETURN pathNodes")) {
                        queryLimits.add((Long) params.get("queryLimit"));
                        return pathResult(3);
                    }
                    if (cypher.contains("AS sinkKey")) {
                        return sinkKeyResult("com.example.Sink.a");
                    }
                    return pathResult(3);
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(2);
        properties.setCallChainAutoExpandMaxLimit(4);
        properties.setCallChainMaxDepth(3);
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties);

        SastCallChainQueryResult result = service.queryCallChainsDetailed(7, "com.example.Sink.*", null);

        assertFalse(result.isTruncated());
        assertEquals(4, result.getLimit());
        assertEquals(3, result.getRawPathCount());
        assertEquals(3, result.getRows().size());
        assertEquals(Arrays.asList(3L, 5L), queryLimits);
    }

    @Test
    void variableLengthQueryReturnsZeroEdgeSinkAsSingleNodeRow() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicReference<String> pathCypher = new AtomicReference<String>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    String cypher = invocation.getArgument(0);
                    if (cypher.contains("RETURN count(sink)")) {
                        return countResult(1L);
                    }
                    if (cypher.contains("AS sinkKey")) {
                        return sinkKeyResult("com.example.Job.run()V");
                    }
                    pathCypher.set(cypher);
                    return singleNodePathResult("com.example.Job.run()V");
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(10);
        properties.setCallChainAutoExpandMaxLimit(10);
        properties.setCallChainMaxDepth(3);
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties);

        SastCallChainQueryResult result = service.queryCallChainsDetailed(7, "com.example.Job.run.*", null);

        assertTrue(pathCypher.get().contains("CALLS*0..3"));
        assertEquals(1, result.getRows().size());
        assertEquals("a", result.getRows().get(0).get("relationship"));
    }

    /**
     * 2026-11-27（靶场项目 239 漏报复盘）：框架模型合成入口节点对链查询不可见——sink 选择、
     * 链首（root）与路径上任意位置三处都排除。合成节点立在真实入口上方时，"保留最深链"去重会把
     * 真实入口链当成它的后缀丢掉，污点引擎随后按 NODE_ID_INVALID 中断。
     */
    @Test
    void chainQueriesHideSyntheticFrameworkEntryNodes() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        List<String> cyphers = new ArrayList<String>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    String cypher = invocation.getArgument(0);
                    cyphers.add(cypher);
                    if (cypher.contains("RETURN count(sink)")) {
                        return countResult(1L);
                    }
                    if (cypher.contains("AS sinkKey")) {
                        return sinkKeyResult("com.example.Job.run()V");
                    }
                    return singleNodePathResult("com.example.Job.run()V");
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(10);
        properties.setCallChainAutoExpandMaxLimit(10);
        properties.setCallChainMaxDepth(3);
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties);

        service.queryCallChainsDetailed(7, "com.example.Job.run.*", null);

        String sinkCount = firstCypherContaining(cyphers, "RETURN count(sink)");
        String sinkKey = firstCypherContaining(cyphers, "AS sinkKey");
        String path = firstCypherContaining(cyphers, "CALLS*0..3");

        assertTrue(sinkCount.contains("coalesce(sink.synthetic, false) = false"),
                "sink 不能是合成节点: " + sinkCount);
        assertTrue(sinkKey.contains("coalesce(sink.synthetic, false) = false"),
                "sink 不能是合成节点: " + sinkKey);
        assertTrue(path.contains("coalesce(root.synthetic, false) = false"),
                "链首不能落在合成节点上: " + path);
        assertTrue(path.contains("coalesce(node.synthetic, false) = false) "),
                "路径上任意位置的合成节点都不可见: " + path);
    }

    private static String firstCypherContaining(List<String> cyphers, String marker) {
        for (String cypher : cyphers) {
            if (cypher.contains(marker)) {
                return cypher;
            }
        }
        throw new AssertionError("缺少查询: " + marker + "，实际发出: " + cyphers);
    }

    @Test
    void queryMapperCallerGraphByMethodIdReturnsMultiplePathsAndMetadata() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicReference<String> cypher = new AtomicReference<String>();
        AtomicReference<Map<String, Object>> params = new AtomicReference<Map<String, Object>>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    cypher.set(invocation.getArgument(0));
                    params.set(invocation.getArgument(1));
                    return mapperCallerPathResult(Arrays.asList(
                            Arrays.asList(
                                    "com.example.Controller.one()V",
                                    "com.example.Service.find()V",
                                    "com.example.UserMapper.find()V"),
                            Arrays.asList(
                                    "com.example.Controller.two()V",
                                    "com.example.Service.find()V",
                                    "com.example.UserMapper.find()V"),
                            Arrays.asList(
                                    "com.example.Service.find()V",
                                    "com.example.UserMapper.find()V")));
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(10);
        properties.setCallChainMaxDepth(4);
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties);

        MapperCallerGraphQueryResult result = service.queryMapperCallerGraphByMethodId(
                7L, "com.example.UserMapper.find()V", 10, 4, 8);

        assertTrue(cypher.get().contains("CALLS*1..4"));
        assertTrue(cypher.get().contains("sink.id = $sinkSelector OR sink.logicalId = $sinkSelector"));
        assertTrue(cypher.get().contains("coalesce(rel.pendingGraphBuildNew, false) = false"));
        assertEquals(11L, params.get().get("queryLimit"));
        assertEquals(1L, params.get().get("sinkScanLimit"));
        assertEquals(3, result.getPathCount());
        assertEquals(3, result.getCallerCount());
        assertEquals(1, result.getDirectCallerCount());
        assertFalse(result.isTruncated());
    }

    @Test
    void queryMapperCallerGraphBySinkPatternHonorsLimitSentinel() {
        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(
                ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicReference<String> cypher = new AtomicReference<String>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    cypher.set(invocation.getArgument(0));
                    return mapperCallerPathResult(Arrays.asList(
                            Arrays.asList("com.example.A.run()V", "com.example.Mapper.find()V"),
                            Arrays.asList("com.example.B.run()V", "com.example.Mapper.find()V"),
                            Arrays.asList("com.example.C.run()V", "com.example.Mapper.find()V")));
                });

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(2);
        properties.setCallChainMaxDepth(3);
        SastCallChainQueryService service = new SastCallChainQueryService(
                driver, mock(Neo4jService.class), properties);

        MapperCallerGraphQueryResult result = service.queryMapperCallerGraphBySinkPattern(
                7, "com.example.Mapper.find.*", 2, 3, 8);

        assertTrue(cypher.get().contains("coalesce(sink.logicalId, sink.id) =~ $sinkSelector"));
        assertEquals(2, result.getPathCount());
        assertTrue(result.isTruncated());
    }

    @Test
    void iterativeFallbackMergesSingleNodeSink() {
        Neo4jService neo4jService = mock(Neo4jService.class);
        List<String> cyphers = new ArrayList<String>();
        when(neo4jService.executeQuery(anyString())).thenAnswer(invocation -> {
            String cypher = invocation.getArgument(0);
            cyphers.add(cypher);
            if (cypher.contains("RETURN a ORDER BY")) {
                Map<String, Object> sink = row("a", "com.example.Job.run()V");
                sink.remove("relationship");
                return Collections.singletonList(sink);
            }
            return Collections.emptyList();
        });
        SastScanProperties properties = new SastScanProperties();
        properties.setVariableLengthPathEnabled(false);
        properties.setCallChainLimit(10);
        SastCallChainQueryService service = new SastCallChainQueryService(
                mock(Driver.class), neo4jService, properties);

        SastCallChainQueryResult result = service.queryCallChainsDetailed(7, "com.example.Job.run.*", null);

        assertEquals(1, result.getRows().size());
        assertEquals("a", result.getRows().get(0).get("relationship"));

        // 迭代回退不走 CallsPathQueryBuilder，可见性条件是手写的：合成节点同样不可见
        String sinkOnly = cyphers.get(0);
        String oneHop = cyphers.get(1);
        assertTrue(sinkOnly.contains("AND coalesce(a.synthetic, false) = false "),
                "单节点 sink 不得是合成节点: " + sinkOnly);
        assertTrue(oneHop.contains("AND coalesce(x.synthetic, false) = false "),
                "调用者不得是合成节点: " + oneHop);
        assertTrue(oneHop.contains("AND coalesce(z.synthetic, false) = false "),
                "被调方不得是合成节点: " + oneHop);
        // 继续向上扩展时，新前置的节点（v）与边（w）同样带上可见性条件
        String extended = ReflectionTestUtils.invokeMethod(
                SastCallChainQueryService.class, "extendQueryString", oneHop, 23);
        assertTrue(extended.contains("(v:Method)-[w:CALLS]->(x:Method)"), extended);
        assertTrue(extended.contains("AND coalesce(w.pendingGraphBuildNew, false) = false "
                + "AND coalesce(v.synthetic, false) = false"), extended);
    }

    @Test
    void isLikelyLimited_detectsSinkAndPathLimitOnlyWhenDiagnosticsAreKnown() {
        assertTrue(SastCallChainQueryService.isLikelyLimited(51, 10, 100, 50));
        assertTrue(SastCallChainQueryService.isLikelyLimited(10, 100, 100, 50));
        assertEquals(false, SastCallChainQueryService.isLikelyLimited(-1, 10, 100, 50));
    }

    private static Map<String, Object> row(String relationship, String... logicalIds) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", relationship);
        String[] vars = relationship.split("->");
        for (int i = 0; i < vars.length; i++) {
            Map<String, Object> props = new HashMap<String, Object>();
            props.put("logicalId", logicalIds[i]);
            props.put("name", "m" + i);
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("properties", props);
            row.put(vars[i], node);
        }
        return row;
    }

    private static Result sinkKeyResult(String... keys) {
        List<Record> records = new ArrayList<Record>();
        for (String key : keys) {
            Record record = mock(Record.class);
            Value value = mock(Value.class);
            when(record.get("sinkKey")).thenReturn(value);
            when(value.asString("")).thenReturn(key);
            records.add(record);
        }
        return resultWithRecords(records);
    }

    private static Result countResult(long sinkCount) {
        Record record = mock(Record.class);
        Value value = mock(Value.class);
        when(record.get("sinkCount")).thenReturn(value);
        when(value.asLong(0L)).thenReturn(sinkCount);
        return resultWithRecords(Collections.singletonList(record));
    }

    private static Result pathResult(int count) {
        List<Record> records = new ArrayList<Record>();
        for (int i = 0; i < count; i++) {
            Record record = mock(Record.class);
            Value value = mock(Value.class);
            when(record.get("pathNodes")).thenReturn(value);
            List<Object> pathNodes = Arrays.<Object>asList(
                    node(i * 2L + 1L, "com.example.Root" + i + ".call()V"),
                    node(i * 2L + 2L, "com.example.Sink.exec()V"));
            when(value.asList()).thenReturn(pathNodes);
            records.add(record);
        }
        return resultWithRecords(records);
    }

    private static Result mapperCallerPathResult(List<List<String>> paths) {
        List<Record> records = new ArrayList<Record>();
        long id = 1L;
        for (List<String> path : paths) {
            Record record = mock(Record.class);
            Value value = mock(Value.class);
            when(record.get("pathNodes")).thenReturn(value);
            List<Object> nodes = new ArrayList<Object>();
            for (String logicalId : path) {
                nodes.add(node(id++, logicalId));
            }
            when(value.asList()).thenReturn(nodes);
            records.add(record);
        }
        return resultWithRecords(records);
    }

    private static Result singleNodePathResult(String logicalId) {
        Record record = mock(Record.class);
        Value value = mock(Value.class);
        when(record.get("pathNodes")).thenReturn(value);
        List<Object> nodes = Collections.<Object>singletonList(node(91L, logicalId));
        when(value.asList()).thenReturn(nodes);
        return resultWithRecords(Collections.singletonList(record));
    }

    private static Result resultWithRecords(List<Record> records) {
        Result result = mock(Result.class);
        AtomicInteger index = new AtomicInteger(0);
        when(result.hasNext()).thenAnswer(invocation -> index.get() < records.size());
        when(result.next()).thenAnswer(invocation -> records.get(index.getAndIncrement()));
        return result;
    }

    private static Node node(long id, String logicalId) {
        Node node = mock(Node.class);
        when(node.id()).thenReturn(id);
        when(node.labels()).thenReturn(Collections.singletonList("Method"));
        Map<String, Object> props = new HashMap<String, Object>();
        props.put("id", String.valueOf(id));
        props.put("logicalId", logicalId);
        props.put("name", "method" + id);
        when(node.asMap()).thenReturn(props);
        return node;
    }
}
