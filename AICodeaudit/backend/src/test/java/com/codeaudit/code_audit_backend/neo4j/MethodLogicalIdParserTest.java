package com.codeaudit.code_audit_backend.neo4j;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MethodLogicalIdParserTest {

    @Test
    void parsesInnerClassMethod() {
        MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(
                "com.foo.Outer$Inner.work()V");
        assertEquals("com.foo.Outer$Inner", key.getClassName());
        assertEquals("work", key.getMethodName());
        assertEquals("()V", key.getSignature());
    }

    @Test
    void parsesMethodWithFqnParameterDescriptor() {
        MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(
                "com.foo.Bar.run(Lcom.foo.Other;)V");
        assertEquals("com.foo.Bar", key.getClassName());
        assertEquals("run", key.getMethodName());
        assertEquals("(Lcom.foo.Other;)V", key.getSignature());
    }

    @Test
    void parsesConstructor() {
        MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(
                "com.foo.Outer$Inner.<init>(Ljava/lang/String;)V");
        assertEquals("com.foo.Outer$Inner", key.getClassName());
        assertEquals("<init>", key.getMethodName());
        assertEquals("(Ljava/lang/String;)V", key.getSignature());
    }
}
