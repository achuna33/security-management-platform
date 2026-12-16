package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-250 Tier A：globalRefutations[] 的宽松解析（kind/pattern/claim 齐才采信）。
 */
class ChainContractAnswerGlobalRefutationParseTest {

    @Test
    void 完整断言解析采信() {
        ChainContractAnswer answer = ChainContractAnswerParser.parse("{\"is_vulnerable\":\"不是漏洞！\","
                + "\"globalRefutations\":[{\"kind\":\"PATTERN_ABSENT\","
                + "\"pattern\":\"ZipEntry|ZipInputStream|getNextEntry|unzip|ZipFile\","
                + "\"corpus\":\"project\",\"claim\":\"全库无解压 API\"}]}");
        assertEquals(1, answer.getGlobalRefutations().size());
        ChainContractAnswer.GlobalRefutation claim = answer.getGlobalRefutations().get(0);
        assertEquals("PATTERN_ABSENT", claim.getKind());
        assertEquals("ZipEntry|ZipInputStream|getNextEntry|unzip|ZipFile", claim.getPattern());
        assertEquals("project", claim.getCorpus());
        assertEquals("全库无解压 API", claim.getClaim());
    }

    @Test
    void 缺关键字段的断言丢弃() {
        ChainContractAnswer answer = ChainContractAnswerParser.parse("{\"globalRefutations\":["
                + "{\"kind\":\"PATTERN_ABSENT\"},"
                + "{\"pattern\":\"int x\",\"corpus\":\"project\",\"claim\":\"缺 kind\"}]}");
        assertTrue(answer.getGlobalRefutations().isEmpty());
    }

    @Test
    void 老格式无该字段_空集合() {
        ChainContractAnswer answer = ChainContractAnswerParser.parse(
                "{\"is_vulnerable\":\"存在漏洞！\",\"chains\":[{\"chainId\":\"c1\",\"verdict\":\"CONFIRMED\"}]}");
        assertNotNull(answer.getGlobalRefutations());
        assertTrue(answer.getGlobalRefutations().isEmpty());
    }
}
