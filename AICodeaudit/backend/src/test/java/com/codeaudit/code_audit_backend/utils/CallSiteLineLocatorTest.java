package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CallSiteLineLocatorTest {

    private static final String SERVICE_SOURCE =
            "package com.example.service;\n"
                    + "import java.sql.PreparedStatement;\n"
                    + "public class UserService {\n"
                    + "    public void handle(String sql) throws Exception {\n"
                    + "        PreparedStatement stmt = null;\n"
                    + "        stmt.execute(sql);\n"
                    + "    }\n"
                    + "    public void other() {\n"
                    + "        System.out.println(\"x\");\n"
                    + "    }\n"
                    + "}\n";

    @Test
    void locate_methodCallInCallerMethod() {
        String logicalId = "java.sql.PreparedStatement.execute(Ljava/lang/String;)Z";
        int line = CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", logicalId, 3);
        assertEquals(6, line);
    }

    @Test
    void locate_scopedToCallerMethodName() {
        String logicalId = "java.io.PrintStream.println(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", logicalId, 0);
        assertEquals(0, line);
    }

    @Test
    void locate_disambiguatesWithPrimaryLine() {
        String source =
                "package com.example;\n"
                        + "public class Foo {\n"
                        + "    public void run() {\n"
                        + "        bar(\"a\");\n"
                        + "        bar(\"b\");\n"
                        + "    }\n"
                        + "    private void bar(String s) {}\n"
                        + "}\n";
        String logicalId = "com.example.Foo.bar(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(source, "run", logicalId, 4);
        assertEquals(5, line);
    }

    @Test
    void locate_constructorCall() {
        String source =
                "package com.example;\n"
                        + "import java.io.FileReader;\n"
                        + "public class ReaderService {\n"
                        + "    public void read(String path) throws Exception {\n"
                        + "        FileReader reader = new FileReader(path);\n"
                        + "        reader.close();\n"
                        + "    }\n"
                        + "}\n";
        String logicalId = "java.io.FileReader.(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(source, "read", logicalId, 3);
        assertEquals(5, line);
    }

    @Test
    void locate_returnsZeroWhenCalleeLogicalIdInvalid() {
        assertEquals(0, CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", "invalid", 0));
    }
}
