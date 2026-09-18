package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallContextKeyTest {

    @Test
    void distinctCallSitesDoNotCollapseTwoInvocations() {
        CodeParser.DataFlowRelation first = relation("tainted", "[method]Helper.echo(", 0, 10);
        CodeParser.DataFlowRelation second = relation("safe", "[method]Helper.echo(", 0, 12);

        assertEquals(2, CallContextKey.distinctCallSites(Arrays.asList(first, second), "echo"));
        assertTrue(CallContextKey.multipleCallSites(Arrays.asList(first, second), "echo"));
        assertEquals("Helper.echo@10#0", CallContextKey.of("Helper.echo", 10, 0));
    }

    private static CodeParser.DataFlowRelation relation(String source, String target, int argIndex, int line) {
        CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
        relation.setSourceVariable(source);
        relation.setTargetVariable(target);
        relation.setArgIndex(argIndex);
        relation.setLine(line);
        return relation;
    }
}
