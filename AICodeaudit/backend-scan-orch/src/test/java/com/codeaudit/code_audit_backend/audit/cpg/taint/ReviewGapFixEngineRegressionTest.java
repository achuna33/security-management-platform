package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.FindingVerdictGate;
import com.codeaudit.code_audit_backend.analysis.ScanSourceExemptionPolicy;
import com.codeaudit.code_audit_backend.audit.detector.ConfigHardcodedCredentialDetector;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * G3/G4/G5/G7（2026-11-04 复核批量排查）引擎侧回归锁定。
 * 依据《docs/复核批量排查-2026-11-04.md》§3 对应误报族：
 * nacos src/test SSRF（G3）、jeecg 生成模板 XML（G5）、零参数 sink 17 条（G4）、
 * 若依 messages.properties i18n 文案（G7）。
 */
class ReviewGapFixEngineRegressionTest {

    /** 外部目录：两条确定性条目（正参数位 / receiver 位），不依赖内置 catalog 资源在模块间的分布。 */
    @BeforeAll
    static void installCatalog() throws Exception {
        Path catalog = Files.createTempFile("sink-catalog-g4-test", ".json");
        Files.write(catalog, ("{\"defaultArgs\":[0],\"sinks\":["
                + "{\"match\":\"httpdelete\",\"args\":[0]},"
                + "{\"match\":\"executequery\",\"args\":[-1]}"
                + "]}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        System.setProperty("audit.taint-tracking.sink-catalog", catalog.toString());
        TaintSinkCatalog.resetForTests();
    }

    @AfterAll
    static void removeCatalog() {
        System.clearProperty("audit.taint-tracking.sink-catalog");
        TaintSinkCatalog.resetForTests();
    }

    // ---- G3/G5：扫描源豁免 ----

    @Test
    void testSourcePathsAreExempted() {
        assertEquals("TEST_SOURCE", ScanSourceExemptionPolicy.exemptionReason(
                "address/src/test/java/com/alibaba/nacos/address/SimpleHttpTestUtils.java",
                "SimpleHttpTestUtils.java"));
        assertEquals("CODEGEN_TEMPLATE", ScanSourceExemptionPolicy.exemptionReason(
                "jeecg/code-template-online/default/tree/java/mapper/xml/${entityName}Mapper.xml",
                "${entityName}Mapper.xml"));
        assertEquals("CODEGEN_TEMPLATE", ScanSourceExemptionPolicy.exemptionReason(
                "code-template-online/inner-table/onetomany/mapper/xml/[1-n]Mapper.xml",
                "[1-n]Mapper.xml"));
    }

    @Test
    void productionSourcesAreNotExempted() {
        assertNull(ScanSourceExemptionPolicy.exemptionReason(
                "src/main/java/com/example/UserController.java", "UserController.java"));
        assertNull(ScanSourceExemptionPolicy.exemptionReason(
                "src/main/resources/mapper/SysDictMapper.xml", "SysDictMapper.xml"));
        // 测试相关命名但非测试目录不误伤
        assertNull(ScanSourceExemptionPolicy.exemptionReason(
                "src/main/java/com/example/TestDataBuilder.java", "TestDataBuilder.java"));
    }

    // ---- G4：零参数 sink UNEXPLOITABLE 终局 ----

    @Test
    void zeroArgSinkWithNonReceiverSpecIsUnexploitable() {
        TaintSinkSpec spec = new TaintSinkSpec(1L, "httpDelete", null, "HttpSimpleClient.httpDelete()");
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateLastHop(
                "HttpSimpleClient.httpDelete()", Collections.<Integer>emptyList(), spec, true, false);
        assertEquals(FindingVerdict.UNEXPLOITABLE, outcome.getVerdict(),
                "零实参 + 危险位为正参数位：载荷无承载位 → UNEXPLOITABLE");
    }

    @Test
    void zeroArgReceiverSinkStaysCandidate() {
        TaintSinkSpec spec = new TaintSinkSpec(1L, "executeQuery", null, "PreparedStatement.executeQuery()");
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateLastHop(
                "PreparedStatement.executeQuery()", Collections.<Integer>emptyList(), spec, true, false);
        assertEquals(FindingVerdict.CANDIDATE, outcome.getVerdict(),
                "receiver 型零参调用（executeQuery）：receiver 污染路径存在 → 维持候选");
    }

    @Test
    void zeroArgSinkWithoutSpecStaysCandidate() {
        SinkMatcher.Outcome outcome = SinkMatcher.evaluateLastHop(
                "Random.<init>()", Collections.emptyList(), null, true, false);
        assertEquals(FindingVerdict.CANDIDATE, outcome.getVerdict(),
                "无规则规格（语义未知）不猜：维持候选口径");
    }

    @Test
    void unexploitableIsEvidenceOnlyAndNegative() {
        assertTrue(FindingVerdictGate.isEvidenceOnly(FindingVerdict.UNEXPLOITABLE),
                "UNEXPLOITABLE 只落证据不落漏洞行");
        assertFalse(FindingVerdictGate.shouldPersistVulnerability(FindingVerdict.UNEXPLOITABLE, false));
        assertEquals(Boolean.FALSE, FindingVerdict.UNEXPLOITABLE.toLegacyHit(),
                "否定性投影与 NOT_REACHABLE 同档");
    }

    // ---- G7：i18n 文案值形态排除 ----

    @Test
    void i18nMessageValuesAreNotCredentials() {
        ConfigHardcodedCredentialDetector detector = new ConfigHardcodedCredentialDetector();
        String properties = "#错误消息\n"
                + "user.password.not.match=用户不存在/密码错误\n"
                + "user.password.retry.limit.count=密码输入错误{0}次\n"
                + "spring.datasource.password=Pr0d_S3cret_Pwd\n";
        List<VulnerabilityDTO> findings = detector.detect(properties, "properties",
                "i18n/messages.properties");
        assertEquals(1, findings.size(), "仅真实口令命中，i18n 文案两条不命中");
        assertTrue(findings.get(0).getDescription().contains("spring.datasource.password"));
    }
}
