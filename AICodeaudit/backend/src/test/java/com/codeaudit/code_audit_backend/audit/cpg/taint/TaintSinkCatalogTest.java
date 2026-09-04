package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintSinkCatalogTest {

    @Test
    void builtinCatalogMatchesHistoricalSinkSemantics() {
        TaintSinkCatalog catalog = TaintSinkCatalog.getInstance();

        // receiver 型 Sink
        Set<Integer> receiver = catalog.dangerousArgumentIndices("java.io.objectinputstream.readobject");
        assertTrue(receiver.contains(Integer.valueOf(TaintSinkSpec.RECEIVER_INDEX)));

        // SQL 族与命令执行：arg0
        assertTrue(catalog.dangerousArgumentIndices("org.springframework.jdbc.core.jdbctemplate.query")
                .contains(Integer.valueOf(0)));
        assertTrue(catalog.dangerousArgumentIndices("java.lang.runtime.exec")
                .contains(Integer.valueOf(0)));

        // M1：未知 Sink 默认 {0}，不再返回空集
        Set<Integer> unknown = catalog.dangerousArgumentIndices("com.custom.unknownsink.consume");
        assertEquals(1, unknown.size());
        assertTrue(unknown.contains(Integer.valueOf(0)));
    }

    @Test
    void parseHonorsFirstMatchAndDefaultArgs() throws Exception {
        String json = "{"
                + "\"defaultArgs\": [1],"
                + "\"sinks\": ["
                + "  {\"match\": \"special.sink\", \"args\": [2]},"
                + "  {\"match\": \"sink\", \"args\": [0]}"
                + "]}";
        TaintSinkCatalog catalog = TaintSinkCatalog.parse(
                new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));

        // 首条命中生效
        assertTrue(catalog.dangerousArgumentIndices("com.demo.special.sink").contains(Integer.valueOf(2)));
        // 次条命中
        assertTrue(catalog.dangerousArgumentIndices("com.demo.other.sink").contains(Integer.valueOf(0)));
        // 未命中 → defaultArgs
        assertTrue(catalog.dangerousArgumentIndices("com.demo.nomatch").contains(Integer.valueOf(1)));
        assertFalse(catalog.dangerousArgumentIndices("com.demo.nomatch").contains(Integer.valueOf(0)));
    }

    @Test
    void sanitizerCatalogKeepsBuiltinWhitelistWhenEmpty() {
        // 默认 sanitizer-catalog.json（additional/excluded 均为空）不改变内置白名单
        TaintSanitizerRegistry registry = TaintSanitizerRegistry.create(null);
        assertTrue(registry.isSanitizerCall("HtmlUtils.htmlEscape"));
        assertTrue(registry.isSanitizerCall("stmt.setString"));
        assertFalse(registry.isSanitizerCall("conn.prepareStatement"));
    }
}
