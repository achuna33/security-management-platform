package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-172：断点前沿调用点预扫描——多方法一次遍历、zeroHit/命中三态标注、降级口径。
 */
class FrontierCallSitePrescanTest {

    @TempDir
    Path dir;

    @Test
    void prescanClassifiesZeroHitAndCallerNodes(@TempDir Path zipDir) throws Exception {
        try (ProjectArchiveSession session = openZip(zipDir, "prescan.zip")) {
            AuditChain zeroChain = frontierChain("ch-zero", "sendPost", "HttpUtils.java");
            AuditChain hitChain = frontierChain("ch-hit", "saveOrder", "OrderService.java");
            FrontierCallSitePrescan prescan = new FrontierCallSitePrescan();
            FrontierCallSitePrescan.PrescanResult result =
                    prescan.prescan(Arrays.asList(zeroChain, hitChain), 6, session);
            assertEquals(2, result.byNode.size());
            FrontierCallSitePrescan.NodePrescan zero = result.byNode.values().stream()
                    .filter(n -> n.nodeSignature.contains("sendPost")).findFirst().orElse(null);
            FrontierCallSitePrescan.NodePrescan hit = result.byNode.values().stream()
                    .filter(n -> n.nodeSignature.contains("saveOrder")).findFirst().orElse(null);
            assertNotNull(zero);
            assertTrue(zero.parsed);
            assertTrue(zero.isZeroHit(), "sendPost 全项目零调用");
            assertNotNull(hit);
            assertTrue(hit.parsed);
            assertTrue(hit.callSites >= 1, "saveOrder 有调用点");
            assertFalse(hit.isZeroHit());
            assertTrue(result.scannedFiles >= 3);
        }
    }

    @Test
    void frontierSectionAnnotatesThreeStates(@TempDir Path zipDir) throws Exception {
        try (ProjectArchiveSession session = openZip(zipDir, "inject.zip")) {
            FrontierCallSitePrescan prescan = new FrontierCallSitePrescan();
            List<AuditChain> chains = Arrays.asList(
                    frontierChain("ch-zero", "sendPost", "HttpUtils.java"),
                    frontierChain("ch-hit", "saveOrder", "OrderService.java"));
            FrontierCallSitePrescan.PrescanResult result = prescan.prescan(chains, 6, session);
            String section = ChainContractPrompts.buildFrontierSection(chains, 6, result);
            assertTrue(section.contains("## 待修前沿（断链断点）"));
            assertTrue(section.contains("预扫"), "应包含预扫标注");
            assertTrue(section.matches("(?s).*sendPost.*全文 0 命中.*可径直作不可达证据引用.*"),
                    "zeroHit 断点应标注可作不可达证据");
            assertTrue(section.matches("(?s).*saveOrder.*命中调用点 \\d+ 处.*verify_no_callers 展开.*"),
                    "有调用断点应标注按需展开");
            // 无预扫（null）回退既有格式：无预扫口径说明与行尾标注
            String legacy = ChainContractPrompts.buildFrontierSection(chains, 6);
            assertFalse(legacy.contains("预扫"));
            assertEquals(legacy, ChainContractPrompts.buildFrontierSection(chains, 6, null));
        }
    }

    @Test
    void degradesWhenSessionMissingOrChainsEmpty(@TempDir Path zipDir) throws Exception {
        FrontierCallSitePrescan prescan = new FrontierCallSitePrescan();
        // 会话 null / 未就绪、空链、非断点链 → 空结果（注入段降级无标注）
        assertTrue(prescan.prescan(Collections.<AuditChain>emptyList(), 6, null).isEmpty());
        try (ProjectArchiveSession session = openZip(zipDir, "empty.zip")) {
            assertTrue(prescan.prescan(Collections.<AuditChain>emptyList(), 6, session).isEmpty());
            AuditChain normal = AuditChain.builder()
                    .chainId("ch-normal")
                    .entry(EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).build())
                    .edges(Collections.singletonList(edge("sendPost", "HttpUtils.java")))
                    .build();
            assertTrue(prescan.prescan(Collections.singletonList(normal), 6, session).isEmpty(),
                    "HTTP_ROUTE 入口链不是断点，不预扫");
        }
    }

    /** INTERNAL 入口 + 单边链（断点 = 首跳 from 节点）。 */
    private static AuditChain frontierChain(String chainId, String method, String file) {
        return AuditChain.builder()
                .chainId(chainId)
                .entry(EntryPoint.builder().type(EntryPointType.INTERNAL).build())
                .edges(Collections.singletonList(edge(method, file)))
                .build();
    }

    private static AuditChainEdge edge(String method, String file) {
        return AuditChainEdge.builder()
                .from(MethodRef.builder().file(file).method(method).build())
                .to(MethodRef.builder().file("Sink.java").method("execSink").build())
                .build();
    }

    /** sendPost 零调用 / saveOrder 被 FooService 调用一次。 */
    private static ProjectArchiveSession openZip(Path zipDir, String uuid) throws Exception {
        Path zip = zipDir.resolve(uuid);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(zos, "app/src/main/java/com/demo/util/HttpUtils.java",
                    "package com.demo.util;\npublic class HttpUtils {\n"
                            + "    public static String sendPost(String url) { return url; }\n"
                            + "}\n");
            put(zos, "app/src/main/java/com/demo/svc/OrderService.java",
                    "package com.demo.svc;\npublic class OrderService {\n"
                            + "    public String saveOrder(String id) { return id; }\n"
                            + "}\n");
            put(zos, "app/src/main/java/com/demo/web/FooService.java",
                    "package com.demo.web;\npublic class FooService {\n"
                            + "    public String call() { return new com.demo.svc.OrderService().saveOrder(\"1\"); }\n"
                            + "}\n");
        }
        return ProjectArchiveSession.open(zipDir.toString(), uuid, null);
    }

    private static void put(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes("UTF-8"));
        zos.closeEntry();
    }
}
