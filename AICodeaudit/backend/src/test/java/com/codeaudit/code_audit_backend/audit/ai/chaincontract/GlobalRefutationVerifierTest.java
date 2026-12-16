package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-250 Tier A：全局零命中断言的服务端复验矩阵——真实 zip 语料独立 grep，
 * 不采信模型自述。覆盖：零命中通过 / 非零拒绝 / 非法正则拒绝 / kind-corpus 拒绝 /
 * 制品缺席 INCOMPLETE / 空组直通 / 整组放弃（一票否决）。
 */
class GlobalRefutationVerifierTest {

    @TempDir
    Path tempDir;

    private static com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation
    claim(String kind, String pattern, String corpus) {
        com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation claim =
                new com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation();
        claim.setKind(kind);
        claim.setPattern(pattern);
        claim.setCorpus(corpus);
        claim.setClaim("事实断言 " + pattern);
        return claim;
    }

    /** 构造含两条源码行的制品 zip（entry 路径带 src/main/java 前缀进入检索范围）。 */
    private Path artifact(String body) throws Exception {
        Path zip = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        try (ZipOutputStream out = new ZipOutputStream(
                Files.newOutputStream(zip), StandardCharsets.UTF_8)) {
            out.putNextEntry(new ZipEntry("src/main/java/demo/Demo.java"));
            out.write(body.getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        return zip;
    }

    @Test
    void 零命中通过_非零拒绝_互不影响单组语义() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact("int x = 1;\nint y = 2;\n").getFileName().toString(), null)) {
            GlobalRefutationVerifier.Result zero = GlobalRefutationVerifier.verify(
                    Collections.singletonList(claim("PATTERN_ABSENT", "ZipEntry|unzip", "project")), session);
            assertTrue(zero.allPassed);
            assertEquals(GlobalRefutationVerifier.Outcome.PASS, zero.verifications.get(0).outcome);

            GlobalRefutationVerifier.Result nonzero = GlobalRefutationVerifier.verify(
                    Collections.singletonList(claim("PATTERN_ABSENT", "int x", "project")), session);
            assertFalse(nonzero.allPassed);
            assertEquals(GlobalRefutationVerifier.Outcome.REJECTED, nonzero.verifications.get(0).outcome);
            assertTrue(nonzero.firstFailureSummary().contains("复验非零命中"));
        }
    }

    @Test
    void 整组放弃_一条拒绝即全组不通过() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact("int x = 1;\n").getFileName().toString(), null)) {
            List<com.codeaudit.code_audit_backend.audit.ai.chaincontract.ChainContractAnswer.GlobalRefutation> claims =
                    new ArrayList<>();
            claims.add(claim("PATTERN_ABSENT", "ZipEntry", "project"));
            claims.add(claim("PATTERN_ABSENT", "int x", "project"));
            GlobalRefutationVerifier.Result result = GlobalRefutationVerifier.verify(claims, session);
            assertFalse(result.allPassed);
            assertNull(result.verifications.get(0).reason);
            assertTrue(result.verifications.get(1).reason.contains("复验非零命中"));
        }
    }

    @Test
    void 非法正则拒绝_不发起检索() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact("int x = 1;\n").getFileName().toString(), null)) {
            GlobalRefutationVerifier.Result result = GlobalRefutationVerifier.verify(
                    Collections.singletonList(claim("PATTERN_ABSENT", "([unclosed", "project")), session);
            assertFalse(result.allPassed);
            assertEquals(GlobalRefutationVerifier.Outcome.REJECTED, result.verifications.get(0).outcome);
            assertTrue(result.firstFailureSummary().contains("正则无效"));
        }
    }

    @Test
    void 非法kind与不可证corpus拒绝() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact("int x = 1;\n").getFileName().toString(), null)) {
            GlobalRefutationVerifier.Result badKind = GlobalRefutationVerifier.verify(
                    Collections.singletonList(claim("LINE_ABSENT", "int x", "project")), session);
            assertFalse(badKind.allPassed);
            assertEquals(GlobalRefutationVerifier.Outcome.REJECTED, badKind.verifications.get(0).outcome);

            GlobalRefutationVerifier.Result depsCorpus = GlobalRefutationVerifier.verify(
                    Collections.singletonList(claim("PATTERN_ABSENT", "int x", "project+deps")), session);
            assertFalse(depsCorpus.allPassed);
            assertTrue(depsCorpus.firstFailureSummary().contains("corpus 不可复验"));
        }
    }

    @Test
    void 制品缺席整组INCOMPLETE_空组直通() {
        GlobalRefutationVerifier.Result noArchive = GlobalRefutationVerifier.verify(
                Collections.singletonList(claim("PATTERN_ABSENT", "int x", "project")), null);
        assertFalse(noArchive.allPassed);
        assertEquals(GlobalRefutationVerifier.Outcome.INCOMPLETE, noArchive.verifications.get(0).outcome);
        assertTrue(noArchive.firstFailureSummary().contains("制品归档不可用"));

        GlobalRefutationVerifier.Result empty = GlobalRefutationVerifier.verify(Collections.emptyList(), null);
        assertTrue(empty.allPassed);
        assertTrue(empty.verifications.isEmpty());
    }

    @Test
    void 多条全零命中整组通过_命中数入拒因() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), artifact("int x = 1;\nint y = 2;\n").getFileName().toString(), null)) {
            GlobalRefutationVerifier.Result result = GlobalRefutationVerifier.verify(
                    Arrays.asList(claim("PATTERN_ABSENT", "ZipEntry", "project"),
                            claim("PATTERN_ABSENT", "getNextEntry", "project")), session);
            assertTrue(result.allPassed);
            assertEquals(2, result.verifications.size());
            assertNull(result.firstFailureSummary());
        }
    }
}
