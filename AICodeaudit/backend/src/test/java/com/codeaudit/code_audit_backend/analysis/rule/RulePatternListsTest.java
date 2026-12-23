package com.codeaudit.code_audit_backend.analysis.rule;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RulePatternListsTest {

    @Test
    void keepsQuantifierCommasInsideOnePattern() {
        // 「硬编码凭据检测」的 sourcePattern：{20,} 与 {0,2} 里的逗号不是分隔符
        String sourcePattern = "(?:\"[A-Za-z0-9+/]{20,}={0,2}\"|\"[A-Fa-f0-9]{32,}\")";

        assertEquals(Collections.singletonList(sourcePattern), RulePatternLists.parse(sourcePattern));
    }

    @Test
    void splitsPlainTextInputOnNewlinesAndCommas() {
        assertEquals(Arrays.asList("getParameter", "getHeader", "@RequestParam"),
                RulePatternLists.parse("getParameter\r\ngetHeader, @RequestParam,\n"));
        assertEquals(Collections.emptyList(), RulePatternLists.parse(" , \n "));
        assertEquals(Collections.emptyList(), RulePatternLists.parse(null));
    }

    @Test
    void readsJsonArrayItemsVerbatim() {
        assertEquals(Arrays.asList("a{1,2}", "x,y", "[{"),
                RulePatternLists.parse("[\"a{1,2}\", \"x,y\", \"[{\", null, \" \"]"));
    }

    @Test
    void treatsNonArrayBracketAsPlainText() {
        // 以 [ 开头但不是 JSON 数组：按纯文本处理（运营粘贴的正则字符类）
        assertEquals(Collections.singletonList("[a-z]{2,4}"), RulePatternLists.parse("[a-z]{2,4}"));
    }

    @Test
    void stillSplitsCommasOutsideQuantifiers() {
        // 字符类里的逗号、转义花括号之后的逗号仍是分隔符；这类模式须用 JSON 数组书写
        assertEquals(Arrays.asList("[{", "}]"), RulePatternLists.parse("[{,}]"));
        assertEquals(Arrays.asList("a\\{20", "}"), RulePatternLists.parse("a\\{20,}"));
    }
}
