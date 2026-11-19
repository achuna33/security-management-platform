package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class CallChainFrameCompletenessTest {
    @Test
    void legacyScriptWindowsAreNotCompleteJustBecauseTheyAreNonempty() {
        for (String signature : Arrays.asList("js:src/app.ts#load", "php:src/app.php#load", "python:app.py#load")) {
            CallChainFrame frame = CallChainFrame.builder().logicalSignature(signature)
                    .methodBlock("partial source").fullCode(true).build();
            assertEquals("WINDOW", frame.getCodeExtent());
            assertFalse(frame.isFullCode());
        }
    }

    @Test
    void explicitWindowCannotBePromotedByLegacyBoolean() {
        CallChainFrame frame = CallChainFrame.builder().logicalSignature("demo.App.load()")
                .methodBlock("partial").codeExtent("WINDOW").fullCode(true).build();
        assertFalse(frame.isFullCode());
    }
}
