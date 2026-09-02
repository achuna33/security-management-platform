package com.codeaudit.code_audit_backend.audit.cpg.taint;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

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
}
