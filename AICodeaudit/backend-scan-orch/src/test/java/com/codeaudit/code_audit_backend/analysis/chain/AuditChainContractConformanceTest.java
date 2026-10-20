package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.BackEdgeRecord;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainSource;
import com.codeaudit.code_audit_backend.analysis.chain.model.ChainVerdict;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.model.EdgeOrigin;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.EvidenceRef;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * audit-chain-v1 契约一致性：canonical 样本经 Jackson 序列化后与
 * contracts/audit-chain-v1/fixtures 黄金文件做 JSON 树比对（对齐 WorkerContractConformanceTest 模式）。
 * <p>
 * 黄金文件重生成：{@code mvn test -Dtest=AuditChainContractConformanceTest -Dcontract.update=true}
 * （仅在模型字段有意变更并同步 schema 后使用，随 PR 评审提交新黄金）。
 */
class AuditChainContractConformanceTest {

    private static final String CONTRACT_DIR = System.getProperty("contract.dir",
            Paths.get("..", "contracts", "audit-chain-v1", "fixtures").toString());

    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        objectMapper.enable(SerializationFeature.INDENT_OUTPUT);
    }

    @Test
    void auditChainSerializationMatchesGoldenFixture() throws Exception {
        AuditChain chain = canonicalChain();
        JsonNode actual = objectMapper.readTree(objectMapper.writeValueAsString(chain));
        Path fixture = Paths.get(CONTRACT_DIR, "audit-chain.sample.json");
        if (Boolean.getBoolean("contract.update")) {
            Files.createDirectories(fixture.getParent());
            Files.write(fixture, objectMapper.writeValueAsString(chain).getBytes(StandardCharsets.UTF_8));
            return;
        }
        assertTrue(Files.exists(fixture), "黄金文件缺失：" + fixture
                + "（先 -Dcontract.update=true 生成并随 PR 提交）");
        JsonNode golden = objectMapper.readTree(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8));
        assertEquals(golden, actual, "AuditChain 序列化与 audit-chain-v1 黄金不一致"
                + "（模型有意变更时同步 schema 后重生成黄金）");
    }

    @Test
    void chainVerdictSerializationMatchesGoldenFixture() throws Exception {
        ChainVerdict verdict = canonicalVerdict();
        JsonNode actual = objectMapper.readTree(objectMapper.writeValueAsString(verdict));
        Path fixture = Paths.get(CONTRACT_DIR, "chain-verdict.sample.json");
        if (Boolean.getBoolean("contract.update")) {
            Files.createDirectories(fixture.getParent());
            Files.write(fixture, objectMapper.writeValueAsString(verdict).getBytes(StandardCharsets.UTF_8));
            return;
        }
        assertTrue(Files.exists(fixture), "黄金文件缺失：" + fixture);
        JsonNode golden = objectMapper.readTree(new String(Files.readAllBytes(fixture), StandardCharsets.UTF_8));
        assertEquals(golden, actual, "ChainVerdict 序列化与 audit-chain-v1 黄金不一致");
    }

    /** canonical 样本：覆盖 BOUNDED 覆盖标注、回边留痕、边证据与 HTTP 入口等分支字段。 */
    static AuditChain canonicalChain() {
        MethodRef entry = MethodRef.builder()
                .file("src/main/java/com/foo/OrderController.java")
                .method("create")
                .paramTypes(Arrays.asList("java.lang.String", "com.foo.dto.OrderRequest"))
                .line(58)
                .build();
        MethodRef service = MethodRef.builder()
                .file("src/main/java/com/foo/OrderService.java")
                .method("save")
                .paramTypes(Collections.singletonList("com.foo.dto.OrderRequest"))
                .line(120)
                .build();
        MethodRef sink = MethodRef.builder()
                .file("src/main/java/com/foo/OrderDao.java")
                .method("execUpdate")
                .paramTypes(Collections.singletonList("java.lang.String"))
                .line(210)
                .build();
        List<MethodRef> nodes = Arrays.asList(entry, service, sink);
        // canonical 链的 sink 即末节点（terminal）→ terminal 口径 chainId 与旧算法同值；
        // terminalKey 显式落字段以覆盖契约新字段（TODO-153/PR-A）
        return AuditChain.builder()
                .chainId(ChainNormalizer.chainId(sink, nodes))
                .terminalKey(ChainNormalizer.canonicalMethodKey(sink))
                .sink(sink)
                .ruleKey("sqli-001")
                .ruleVersion("v3")
                .edges(Arrays.asList(
                        AuditChainEdge.builder()
                                .from(entry).to(service)
                                .kind(ChainEdgeKind.STATIC_CALL)
                                .origin(EdgeOrigin.SAST_SEEDED)
                                .evidence(EvidenceRef.builder()
                                        .file("src/main/java/com/foo/OrderController.java")
                                        .lineStart(58).lineEnd(58).build())
                                .build(),
                        AuditChainEdge.builder()
                                .from(service).to(sink)
                                .kind(ChainEdgeKind.DYNAMIC_DISPATCH)
                                .origin(EdgeOrigin.LLM_PROPOSED)
                                .evidence(EvidenceRef.builder()
                                        .file("src/main/java/com/foo/OrderService.java")
                                        .lineStart(118).lineEnd(121)
                                        .snippetHash("b6c1f2a3").build())
                                .build()))
                .entry(EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/order/create").build())
                .eqClassKey(ChainNormalizer.equivalenceClassKey(
                        EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/order/create").build(),
                        Arrays.asList("escapeHtml", "paramFilter"), sink))
                .coverage(CoverageNote.builder()
                        .status(CoverageNote.Status.BOUNDED)
                        .boundKind(CoverageNote.BoundKind.DEPTH)
                        .boundValue(12)
                        .reason("调用深度触界截断")
                        .build())
                .source(ChainSource.HYBRID)
                .backEdges(Collections.singletonList(BackEdgeRecord.builder()
                        .fromKey("src/main/java/com/foo/orderservice.java#save(orderrequest)")
                        .toKey("src/main/java/com/foo/ordercontroller.java#create(string,orderrequest)")
                        .foldedAtIndex(2)
                        .build()))
                .build();
    }

    static ChainVerdict canonicalVerdict() {
        return ChainVerdict.builder()
                .chainId(ChainNormalizer.chainId(
                        MethodRef.builder().file("src/D.java").method("d").build(),
                        Arrays.asList(MethodRef.builder().file("src/D.java").method("d").build())))
                .verdict(ChainVerdict.Verdict.REFUTED)
                .refuteReason(ChainVerdict.RefuteReason.SANITIZER_ON_ALL_PATHS)
                .evidenceRefs(Collections.singletonList(EvidenceRef.builder()
                        .file("src/B.java").lineStart(30).lineEnd(30).build()))
                .note("两条路径在 B.escape 处均已净化，污点不可达 sink")
                .model("glm-4.7-flash@2026-09")
                .build();
    }
}
