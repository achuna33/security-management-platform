package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import com.codeaudit.code_audit_backend.audit.SastScanProperties;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ArtifactFindingCallGraphResolverTest {

    @Test
    void readArchiveEntryBytesRejectsOversizedXmlEntry() throws Exception {
        byte[] archive = zipWithEntry("mappers/UserMapper.xml", new byte[16]);

        IOException error = assertThrows(
                IOException.class,
                () -> resolver().readArchiveEntryBytes(
                        new ByteArrayInputStream(archive),
                        "mappers/UserMapper.xml",
                        "",
                        8L,
                        64L));

        assertTrue(error.getMessage().contains("entry exceeds max size"));
    }

    @Test
    void readArchiveEntryBytesStillReturnsSmallXmlEntry() throws Exception {
        byte[] xml = "<mapper namespace=\"demo.UserMapper\"/>".getBytes(StandardCharsets.UTF_8);
        byte[] archive = zipWithEntry("mappers/UserMapper.xml", xml);

        byte[] found = resolver().readArchiveEntryBytes(
                new ByteArrayInputStream(archive),
                "mappers/UserMapper.xml",
                "",
                128L,
                128L);

        assertArrayEquals(xml, found);
    }

    @Test
    void resolveAddsMapperCallerGraphWhileKeepingPrimaryChain() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.singletonList(method("project#mapper", "UserMapper", "com.example.UserMapper")));
        when(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.singletonList(method("project#mapper", "UserMapper", "com.example.UserMapper")));

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(50);
        properties.setCallChainMaxDepth(4);

        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicReference<String> cypher = new AtomicReference<String>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    cypher.set(invocation.getArgument(0));
                    return mapperCallerPathResult(Arrays.asList(
                            Arrays.asList("com.example.Controller.one()V", "com.example.Service.find()V", "project#mapper"),
                            Arrays.asList("com.example.Controller.two()V", "com.example.Service.find()V", "project#mapper")));
                });

        ArtifactFindingCallGraphResolver resolver = new ArtifactFindingCallGraphResolver(
                methodRepository,
                new SastCallChainQueryService(driver, mock(com.codeaudit.code_audit_backend.service.Neo4jService.class), properties),
                mock(CallGraphParseService.class));
        ReflectionTestUtils.setField(resolver, "callChainMaxDepth", 4);
        ReflectionTestUtils.setField(resolver, "queryTimeoutSeconds", 8);
        ReflectionTestUtils.setField(resolver, "callChainLimit", 50);
        ReflectionTestUtils.setField(resolver, "callChainAutoExpandMaxLimit", 200);

        com.codeaudit.code_audit_backend.dto.VulnerabilityDTO dto = new com.codeaudit.code_audit_backend.dto.VulnerabilityDTO();
        dto.setFile("src/main/resources/mapper/UserMapper.xml");
        dto.setMethodName("find");
        dto.setLine("12");
        String json = resolver.resolve(1L, dto, null);

        assertTrue(cypher.get().contains("CALLS*1..4"));
        Map<String, Object> callGraph = JSON.parseObject(json, Map.class);
        assertEquals("a->b->c", callGraph.get("relationship"));
        Map<String, Object> mapperCallerGraph = (Map<String, Object>) callGraph.get("mapperCallerGraph");
        assertEquals("mapper-caller-graph/v1", mapperCallerGraph.get("schemaVersion"));
        assertEquals(2, ((List<?>) mapperCallerGraph.get("chains")).size());
        assertFalse(((List<?>) mapperCallerGraph.get("directCallers")).isEmpty());
    }

    @Test
    void resolveAutoExpandsMapperCallerGraphWhenInitialLimitIsTruncated() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.singletonList(method("project#mapper", "UserMapper", "com.example.UserMapper")));
        when(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.singletonList(method("project#mapper", "UserMapper", "com.example.UserMapper")));

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(2);
        properties.setCallChainMaxDepth(4);

        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicInteger mapperPathQueries = new AtomicInteger();
        AtomicReference<List<Long>> queryLimits = new AtomicReference<List<Long>>(new ArrayList<Long>());
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    Map<String, Object> params = invocation.getArgument(1);
                    Long queryLimit = (Long) params.get("queryLimit");
                    queryLimits.get().add(queryLimit);
                    int queryNo = mapperPathQueries.incrementAndGet();
                    return mapperCallerPathResult(queryNo == 1
                            ? Arrays.asList(
                                    Arrays.asList("com.example.Controller.one()V", "project#mapper"),
                                    Arrays.asList("com.example.Controller.two()V", "project#mapper"),
                                    Arrays.asList("com.example.Controller.three()V", "project#mapper"))
                            : Arrays.asList(
                                    Arrays.asList("com.example.Controller.one()V", "project#mapper"),
                                    Arrays.asList("com.example.Controller.two()V", "project#mapper"),
                                    Arrays.asList("com.example.Controller.three()V", "project#mapper")));
                });

        ArtifactFindingCallGraphResolver resolver = new ArtifactFindingCallGraphResolver(
                methodRepository,
                new SastCallChainQueryService(driver, mock(com.codeaudit.code_audit_backend.service.Neo4jService.class), properties),
                mock(CallGraphParseService.class));
        ReflectionTestUtils.setField(resolver, "callChainMaxDepth", 4);
        ReflectionTestUtils.setField(resolver, "queryTimeoutSeconds", 8);
        ReflectionTestUtils.setField(resolver, "callChainLimit", 2);
        ReflectionTestUtils.setField(resolver, "callChainAutoExpandMaxLimit", 4);

        com.codeaudit.code_audit_backend.dto.VulnerabilityDTO dto = new com.codeaudit.code_audit_backend.dto.VulnerabilityDTO();
        dto.setFile("src/main/resources/mapper/UserMapper.xml");
        dto.setMethodName("find");
        dto.setLine("12");
        String json = resolver.resolve(1L, dto, null);

        Map<String, Object> callGraph = JSON.parseObject(json, Map.class);
        Map<String, Object> mapperCallerGraph = (Map<String, Object>) callGraph.get("mapperCallerGraph");
        assertEquals(Arrays.asList(3L, 5L), queryLimits.get());
        assertEquals(2, mapperPathQueries.get());
        assertEquals(3, ((List<?>) mapperCallerGraph.get("chains")).size());
        assertFalse((Boolean) mapperCallerGraph.get("truncated"));
    }

    @Test
    void resolveUsesXmlNamespaceAsStrongMapperBinding() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                eq(1L), eq("com.example.ExactMapper"), eq("find")))
                .thenReturn(Collections.singletonList(method(
                        "exact#find", "find", "com.example.ExactMapper")));
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                eq(1L), eq("UserMapper"), eq("find")))
                .thenReturn(Collections.singletonList(method(
                        "fallback#find", "find", "UserMapper")));

        SastScanProperties properties = new SastScanProperties();
        properties.setCallChainLimit(10);
        properties.setCallChainMaxDepth(4);

        Driver driver = mock(Driver.class);
        Session session = mock(Session.class);
        Transaction tx = mock(Transaction.class);
        when(driver.session()).thenReturn(session);
        when(session.readTransaction(ArgumentMatchers.<TransactionWork<Object>>any(), any(TransactionConfig.class)))
                .thenAnswer(invocation -> ((TransactionWork<?>) invocation.getArgument(0)).execute(tx));
        AtomicReference<Map<String, Object>> queryParams = new AtomicReference<Map<String, Object>>();
        when(tx.run(anyString(), ArgumentMatchers.<Map<String, Object>>any()))
                .thenAnswer(invocation -> {
                    queryParams.set(invocation.getArgument(1));
                    return mapperCallerPathResult(Collections.singletonList(Arrays.asList(
                            "com.example.Controller.run()V", "exact#find")));
                });

        ArtifactFindingCallGraphResolver resolver = new ArtifactFindingCallGraphResolver(
                methodRepository,
                new SastCallChainQueryService(driver, mock(com.codeaudit.code_audit_backend.service.Neo4jService.class), properties),
                mock(CallGraphParseService.class));
        ReflectionTestUtils.setField(resolver, "callChainMaxDepth", 4);
        ReflectionTestUtils.setField(resolver, "queryTimeoutSeconds", 8);
        ReflectionTestUtils.setField(resolver, "callChainLimit", 10);
        ReflectionTestUtils.setField(resolver, "callChainAutoExpandMaxLimit", 10);

        com.codeaudit.code_audit_backend.dto.VulnerabilityDTO dto = new com.codeaudit.code_audit_backend.dto.VulnerabilityDTO();
        dto.setFile("src/main/resources/mapper/UserMapper.xml");
        dto.setMethodName("find");
        dto.setLine("12");

        List<Method> resolved = ReflectionTestUtils.invokeMethod(
                resolver, "resolveSinkMethods", 1L, dto, "com.example.ExactMapper");

        assertEquals(1, resolved.size());
        assertEquals("exact#find", resolved.get(0).getId());
    }

    /**
     * TODO-195：同名混淆类消歧——两个包各有一类 l（AVUL-SAST-00017416 的
     * common.util.l / desreport.util.l 碰撞形态），按 finding 文件路径推导的包
     * 选定同包候选，不再把两个类的链都拼进调用栈。
     */
    @Test
    void disambiguatesSameSimpleNameAcrossPackagesByFilePathPackage() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.<Method>emptyList());
        when(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                eq(1L), eq("l"), eq("c")))
                .thenReturn(Arrays.asList(
                        method("proj#common", "c", "org.foo.common.util.l"),
                        method("proj#desreport", "c", "org.foo.desreport.util.l")));

        ArtifactFindingCallGraphResolver resolver = new ArtifactFindingCallGraphResolver(
                methodRepository, null, null);

        com.codeaudit.code_audit_backend.dto.VulnerabilityDTO dto =
                new com.codeaudit.code_audit_backend.dto.VulnerabilityDTO();
        dto.setFile("org/foo/desreport/util/l.java");
        dto.setMethodName("c");

        List<Method> resolved = ReflectionTestUtils.invokeMethod(
                resolver, "resolveSinkMethods", 1L, dto, "");

        assertEquals(1, resolved.size(), "文件路径包 org.foo.desreport.util 应唯一定位 desreport 候选");
        assertEquals("proj#desreport", resolved.get(0).getId());
    }

    /** TODO-195：同名跨包且无包信号（文件无目录）→ 宁缺勿错返回空，不编造调用栈。 */
    @Test
    void ambiguousSimpleNameWithoutPackageSignalReturnsNoChain() {
        MethodRepository methodRepository = mock(MethodRepository.class);
        when(methodRepository.findByProjectIdAndClassNameAndMethodName(
                ArgumentMatchers.anyLong(), anyString(), anyString()))
                .thenReturn(Collections.<Method>emptyList());
        when(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                eq(1L), eq("l"), eq("c")))
                .thenReturn(Arrays.asList(
                        method("proj#common", "c", "org.foo.common.util.l"),
                        method("proj#desreport", "c", "org.foo.desreport.util.l")));

        ArtifactFindingCallGraphResolver resolver = new ArtifactFindingCallGraphResolver(
                methodRepository, null, null);

        com.codeaudit.code_audit_backend.dto.VulnerabilityDTO dto =
                new com.codeaudit.code_audit_backend.dto.VulnerabilityDTO();
        dto.setFile("l.java");
        dto.setMethodName("c");

        List<Method> resolved = ReflectionTestUtils.invokeMethod(
                resolver, "resolveSinkMethods", 1L, dto, "");

        assertTrue(resolved.isEmpty(), "跨包碰撞无法消歧 → 返回空（单节点 fallback），不拼接错误链");
    }

    private ArtifactFindingCallGraphResolver resolver() {
        return new ArtifactFindingCallGraphResolver(null, null, null);
    }

    private byte[] zipWithEntry(String name, byte[] bytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            zos.putNextEntry(new ZipEntry(name));
            zos.write(bytes);
            zos.closeEntry();
        }
        return out.toByteArray();
    }

    private static Method method(String id, String name, String className) {
        Method method = new Method();
        method.setId(id);
        method.setLogicalId(id);
        method.setName(name);
        method.setClassName(className);
        method.setProjectId(1L);
        return method;
    }

    private static Result mapperCallerPathResult(List<List<String>> paths) {
        List<Record> records = new ArrayList<Record>();
        long id = 1L;
        for (List<String> path : paths) {
            Record record = mock(Record.class);
            Value value = mock(Value.class);
            when(record.get("pathNodes")).thenReturn(value);
            when(record.containsKey("pathLines")).thenReturn(false);
            List<Object> nodes = new ArrayList<Object>();
            for (String logicalId : path) {
                nodes.add(node(id++, logicalId));
            }
            when(value.asList()).thenReturn(nodes);
            records.add(record);
        }
        return resultWithRecords(records);
    }

    private static Result resultWithRecords(List<Record> records) {
        Result result = mock(Result.class);
        final int[] index = new int[] {0};
        when(result.hasNext()).thenAnswer(invocation -> index[0] < records.size());
        when(result.next()).thenAnswer(invocation -> records.get(index[0]++));
        return result;
    }

    private static Node node(long id, String logicalId) {
        Node node = mock(Node.class);
        when(node.id()).thenReturn(id);
        when(node.labels()).thenReturn(Collections.singletonList("Method"));
        Map<String, Object> props = new HashMap<String, Object>();
        props.put("id", String.valueOf(id));
        props.put("logicalId", logicalId);
        props.put("name", logicalId);
        when(node.asMap()).thenReturn(props);
        return node;
    }
}
