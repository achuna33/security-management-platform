package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SinkArgumentRelatedMethodFinderTest {

    @Test
    void discoversValueProducingSiblingCallFromSinkArgument() {
        String method = "public void doPost(String input) {\n"
                + "    String bar = new Test().doSomething(request, input);\n"
                + "    String fileName = \"/tmp/\" + bar;\n"
                + "    new FileInputStream(fileName);\n"
                + "}";
        CallChainFrame sink = CallChainFrame.builder()
                .className("java.io.FileInputStream")
                .methodName("<init>")
                .logicalSignature("java.io.FileInputStream.(Ljava/lang/String;)V")
                .role(CallChainFrame.FrameRole.SINK)
                .build();

        List<SinkArgumentRelatedMethodFinder.RelatedCall> calls =
                SinkArgumentRelatedMethodFinder.find(method, sink);

        assertEquals(1, calls.size());
        assertEquals("doSomething", calls.get(0).getMethodName());
        assertTrue(calls.get(0).isSameCompilationUnit());
    }
}
