package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * AVUL 编号回退匹配的标题解析：带行号格式（":L{line}"）必须剥离后缀，
 * 否则 evidenceJsonContaining 搜不到证据 JSON 中的方法名（AVUL-SAST-00011062 排查结论）。
 */
class TaintTraceQueryServiceTest {

    @Test
    void plainTitleKeepsMethodName() {
        assertEquals("uploadAdminHeadImage",
                TaintTraceQueryService.extractMethodNameFromTitle(
                        "AccountController.uploadAdminHeadImage.任意文件读取"));
    }

    @Test
    void lineSuffixIsStripped() {
        assertEquals("select",
                TaintTraceQueryService.extractMethodNameFromTitle("xml.select:L74.SQL_INJECTION"));
        assertEquals("selectMoreList",
                TaintTraceQueryService.extractMethodNameFromTitle("xml.selectMoreList:L134.SQL_INJECTION"));
        assertEquals("doPost",
                TaintTraceQueryService.extractMethodNameFromTitle(
                        "BenchmarkTest00174.doPost:L63.COMMAND_INJECTION"));
    }

    @Test
    void malformedTitlesReturnNull() {
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle(null));
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle("  "));
        assertNull(TaintTraceQueryService.extractMethodNameFromTitle("OnlyClassPart"));
        // 前导空段被 split 丢弃，第二段仍是方法名——合法输入，返回方法名
        assertEquals("missingMethod",
                TaintTraceQueryService.extractMethodNameFromTitle(".missingMethod.任意文件读取"));
    }
}
