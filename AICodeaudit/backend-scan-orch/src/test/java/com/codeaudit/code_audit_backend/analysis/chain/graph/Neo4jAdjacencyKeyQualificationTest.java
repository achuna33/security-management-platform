package com.codeaudit.code_audit_backend.analysis.chain.graph;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-195：邻接查询键的包限定资格——后缀/前缀模糊匹配只对包限定键放行，
 * 裸简名键（如 "l.c(...)"，单字母混淆类跨包碰撞的误拼源头）不得走模糊路径。
 */
class Neo4jAdjacencyKeyQualificationTest {

    @Test
    void packageQualifiedKeysPass() {
        assertTrue(Neo4jAdjacencyProvider.isPackageQualified("org.foo.Bar.c(Ljava/lang/String;)"));
        assertTrue(Neo4jAdjacencyProvider.isPackageQualified("org.foo.Bar.c"));
        assertTrue(Neo4jAdjacencyProvider.isPackageQualified("org.jeecg.modules.jmreport.desreport.util.l.c(Ljava/lang/String;)"));
        assertTrue(Neo4jAdjacencyProvider.isPackageQualified("org.foo.Bar$Inner.m()V"), "嵌套类按外层包名判定");
    }

    @Test
    void bareSimpleNameKeysAreRejected() {
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified("l.c(Ljava/lang/String;)"),
                "裸简名键（l.c）不得走模糊匹配——同名异包类会跨包误拼");
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified("l.c"));
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified("Foo.bar"), "默认包键保守拒绝");
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified("Outer$Inner.m"), "默认包嵌套类拒绝");
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified(""));
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified(null));
        assertFalse(Neo4jAdjacencyProvider.isPackageQualified("c"));
    }
}
