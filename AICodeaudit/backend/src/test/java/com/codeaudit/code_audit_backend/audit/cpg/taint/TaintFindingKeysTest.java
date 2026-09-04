package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class TaintFindingKeysTest {

    @Test
    void isolatesVerdictsForRulesSharingTheSameSourceLocation() {
        Map<String, Boolean> verdicts = new HashMap<String, Boolean>();

        TaintFindingKeys.record(verdicts, 10L, "app.Controller:run:12", true);
        TaintFindingKeys.record(verdicts, 20L, "app.Controller:run:12", false);

        assertEquals(Boolean.TRUE,
                TaintFindingKeys.lookup(verdicts, 10L, "app.Controller:run:12"));
        assertEquals(Boolean.FALSE,
                TaintFindingKeys.lookup(verdicts, 20L, "app.Controller:run:12"));
        assertNull(TaintFindingKeys.lookup(verdicts, 30L, "app.Controller:run:12"));
        assertNull(verdicts.get("app.Controller:run:12"));
    }

    @Test
    void keepsAConfirmedPathWhenAnotherPathForTheSameRuleBreaks() {
        Map<String, Boolean> verdicts = new HashMap<String, Boolean>();

        TaintFindingKeys.record(verdicts, 10L, "app.Controller:run:12", true);
        TaintFindingKeys.record(verdicts, 10L, "app.Controller:run:12", false);

        assertEquals(Boolean.TRUE,
                TaintFindingKeys.lookup(verdicts, 10L, "app.Controller:run:12"));
    }

    @Test
    void readsLegacyUnqualifiedVerdictsWhenNoRuleKeysExist() {
        Map<String, Boolean> verdicts = new HashMap<String, Boolean>();
        verdicts.put("app.Controller:run:12", Boolean.TRUE);

        assertEquals(Boolean.TRUE,
                TaintFindingKeys.lookup(verdicts, 10L, "app.Controller:run:12"));
    }

    @Test
    void vulnKeyRendersMissingFieldsAsEmptyString() {
        // M3 修复：记录侧与查找侧共用该构造，缺失字段必须统一为空串（而非 "null"）
        assertEquals("app.Foo:run:12", TaintFindingKeys.vulnKey("app.Foo", "run", Integer.valueOf(12)));
        assertEquals("app.Foo:run:", TaintFindingKeys.vulnKey("app.Foo", "run", null));
        assertEquals("app.Foo:run:", TaintFindingKeys.vulnKey("app.Foo", "run", ""));
        assertEquals("::", TaintFindingKeys.vulnKey(null, null, null));
    }
}
