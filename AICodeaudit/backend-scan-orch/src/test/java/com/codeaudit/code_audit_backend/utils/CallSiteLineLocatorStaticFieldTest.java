package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 静态字段 receiver 的调用点定位回归：
 * log.error(...) 的 log 是类级 static 字段，旧实现只解析参数/局部变量导致类型缺失、定位恒 0。
 */
class CallSiteLineLocatorStaticFieldTest {

    private static final String SOURCE = String.join("\n",
            "package com.example.svc;",
            "import org.slf4j.Logger;",
            "import org.slf4j.LoggerFactory;",
            "public class Svc {",
            "    private static final Logger log = LoggerFactory.getLogger(Svc.class);",
            "",
            "    public String doWork(String input) {",
            "        try {",
            "            return input.trim();",
            "        } catch (Exception e) {",
            "            log.error(\"doWork failed\", e);",
            "            return \"\";",
            "        }",
            "    }",
            "}",
            "");

    @Test
    void locatesCallOnStaticLoggerField() {
        int line = CallSiteLineLocator.locate(SOURCE, "doWork",
                "org.slf4j.Logger.error(Ljava/lang/String;Ljava/lang/Exception;)", 0);
        assertEquals(11, line, "应定位到 log.error 调用行（第 11 行）");
    }

    @Test
    void returnsZeroWhenMethodAbsent() {
        int line = CallSiteLineLocator.locate(SOURCE, "notExist",
                "org.slf4j.Logger.error(Ljava/lang/String;Ljava/lang/Exception;)", 0);
        assertEquals(0, line);
    }
}
