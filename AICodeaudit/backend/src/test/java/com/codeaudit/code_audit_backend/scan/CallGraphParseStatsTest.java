package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphParseStatsTest {

    @Test
    void qualityWarningWhenHighFailureOrEmptyRatio() {
        CallGraphParseStats bad = new CallGraphParseStats(
                "java源码", "AST", 10, 5, 3, 2, 100, 50,
                Collections.<String>singletonList("a.java"),
                Collections.<String>singletonList("b.java"));
        assertTrue(bad.hasQualityWarning());
        assertTrue(bad.hasEmptyEntryWarning());
    }

    @Test
    void qualityOkWhenMostFilesSucceed() {
        CallGraphParseStats ok = new CallGraphParseStats(
                "字节码", "ASM", 100, 95, 3, 2, 5000, 12000,
                Collections.<String>emptyList(), Collections.<String>emptyList());
        assertFalse(ok.hasQualityWarning());
        assertFalse(ok.hasEmptyEntryWarning());
    }

    @Test
    void mergeCombinesCountsAndLists() {
        CallGraphParseStats javaStats = new CallGraphParseStats(
                "混编-源码", "AST", 2, 2, 0, 0, 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList());
        CallGraphParseStats classStats = new CallGraphParseStats(
                "混编-字节码", "ASM", 3, 2, 0, 1, 0, 0,
                Collections.<String>singletonList("Bad.class"),
                Collections.<String>emptyList());

        CallGraphParseStats merged = CallGraphParseStats.merge(
                javaStats, classStats, "混编（java+class）", "AST+ASM", 42, 99);

        assertFalse(merged.hasQualityWarning());
        assertEquals(5, merged.getTotalFiles());
        assertEquals(4, merged.getSuccessFiles());
        assertEquals(1, merged.getFailedFiles());
        assertEquals(42, merged.getTotalNodes());
        assertEquals(99, merged.getTotalEdges());
        assertEquals(1, merged.getFailedEntries().size());
    }

    @Test
    void emptyEntriesWithoutQualityIssueShouldNotWarn() {
        CallGraphParseStats stats = new CallGraphParseStats(
                "字节码", "ASM", 1500, 1479, 21, 0, 17954, 44827,
                Collections.<String>emptyList(),
                Collections.<String>singletonList("oracle/FunCodes.class"));

        assertFalse(stats.hasQualityWarning());
        assertFalse(stats.hasEmptyEntryWarning());
    }

    @Test
    void expectedDataCarrierEmptyEntriesShouldNotTriggerQualityWarning() {
        CallGraphParseStats stats = new CallGraphParseStats(
                "java源码", "AST", 10, 6, 4, 0, 120, 60,
                Collections.<String>emptyList(),
                Arrays.asList(
                        "com/example/GetBdSmsVariableDto.java  [空图: com.example.GetBdSmsVariableDto]",
                        "com/example/ExtractConfigQueryVo.java  [空图: com.example.ExtractConfigQueryVo]",
                        "com/example/UpdateServerConfigReq.java  [空图: com.example.UpdateServerConfigReq]",
                        "com/example/UserQuery.java  [空图: com.example.UserQuery]"));

        assertFalse(stats.hasQualityWarning());
        assertFalse(stats.hasEmptyEntryWarning());
        assertTrue(CallGraphParseStats.isExpectedEmptyEntry(
                "com/example/FooDTO.java  [空图: com.example.FooDTO]"));
    }

    @Test
    void actionableEmptyEntriesShouldStillTriggerQualityWarning() {
        CallGraphParseStats stats = new CallGraphParseStats(
                "java源码", "AST", 10, 6, 4, 0, 120, 60,
                Collections.<String>emptyList(),
                Arrays.asList(
                        "com/example/UserDto.java  [空图: com.example.UserDto]",
                        "com/example/PaymentService.java  [空图: com.example.PaymentService]",
                        "com/example/OrderController.java  [空图: com.example.OrderController]",
                        "com/example/RefundMapper.java  [空图: com.example.RefundMapper]"));

        assertTrue(stats.hasQualityWarning());
        assertTrue(stats.hasEmptyEntryWarning());
        assertFalse(CallGraphParseStats.isExpectedEmptyEntry(
                "com/example/PaymentService.java  [空图: com.example.PaymentService]"));
    }
}
