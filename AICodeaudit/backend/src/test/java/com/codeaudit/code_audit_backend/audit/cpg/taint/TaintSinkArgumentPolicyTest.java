package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintSinkArgumentPolicyTest {

    @Test
    void requiresSqlTextArgumentForJdbcTemplate() {
        String sink = "org.springframework.jdbc.core.JdbcTemplate.query(java.lang.String,java.lang.Object[])";

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(sink, Collections.singletonList(0)));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, Collections.singletonList(1)));
    }

    @Test
    void rejectsPreparedStatementExecutionWithOnlyBoundValuesTainted() {
        String sink = "java.sql.PreparedStatement.executeQuery()";

        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, Collections.<Integer>emptyList()));
    }

    @Test
    void requiresSqlTextArgumentForExtendedDatabaseApis() {
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(
                "jakarta.persistence.EntityManager.createNativeQuery(java.lang.String,java.lang.Class)",
                Collections.singletonList(1)));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(
                "org.jdbi.v3.core.Handle.createQuery(java.lang.String)",
                Collections.singletonList(1)));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(
                "org.jooq.DSLContext.fetch(java.lang.String,java.lang.Object[])",
                Collections.singletonList(1)));

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(
                "org.springframework.r2dbc.core.DatabaseClient.sql(java.lang.String)",
                Collections.singletonList(0)));
    }

    @Test
    void leavesNonSqlRulesUnchanged() {
        String sink = "java.lang.Runtime.exec(java.lang.String)";

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(sink, Arrays.asList(1, 2)));
    }

    @Test
    void nonSqlSinkWithoutTaintedArgumentsIsNotConfirmed() {
        // M2 修复：非 SQL 族 Sink 不再无条件命中 —— 没有任何实参索引被污染时不能确认
        String sink = "java.lang.Runtime.exec(java.lang.String)";

        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, Collections.<Integer>emptyList()));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, null));
    }

    @Test
    void nonSqlSinkWithDangerousSpecRequiresIntersection() {
        // M2 修复：带规则危险参数位时，污染索引必须命中危险位（与单方法分析口径一致）
        String sink = "java.lang.Runtime.exec(java.lang.String)";
        Set<Integer> dangerous = Collections.singleton(Integer.valueOf(0));

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(sink, Arrays.asList(0), dangerous));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, Arrays.asList(1, 2), dangerous));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(
                sink, Collections.<Integer>emptyList(), dangerous));
    }

    @Test
    void receiverBasedSinkRemainsConfirmed() {
        // receiver 危险位（readObject 等）：多跳索引无法表达 receiver 污染，保持历史口径
        String sink = "java.io.ObjectInputStream.readObject()";
        Set<Integer> dangerous = Collections.singleton(Integer.valueOf(TaintSinkSpec.RECEIVER_INDEX));

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(
                sink, Collections.<Integer>emptyList(), dangerous));
    }

    @Test
    void sqlFamilyStillRequiresSqlTextArgumentWithDangerousSpec() {
        String sink = "java.sql.Connection.prepareStatement(java.lang.String)";
        Set<Integer> dangerous = Collections.singleton(Integer.valueOf(0));

        assertTrue(TaintSinkArgumentPolicy.isConfirmedHit(sink, Arrays.asList(0), dangerous));
        assertFalse(TaintSinkArgumentPolicy.isConfirmedHit(sink, Arrays.asList(1), dangerous));
    }
}
