package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.List;
import java.util.Locale;

/** Applies argument-sensitive checks for APIs whose non-SQL arguments are commonly tainted safely. */
public final class TaintSinkArgumentPolicy {

    private TaintSinkArgumentPolicy() {
    }

    public static boolean isConfirmedHit(String sinkLogicalId, List<Integer> taintedArgumentIndices) {
        if (!requiresSqlTextArgument(sinkLogicalId)) {
            return true;
        }
        return taintedArgumentIndices != null && taintedArgumentIndices.contains(Integer.valueOf(0));
    }

    static boolean requiresSqlTextArgument(String sinkLogicalId) {
        String normalized = sinkLogicalId == null
                ? ""
                : sinkLogicalId.toLowerCase(Locale.ROOT);
        return normalized.startsWith("java.sql.statement.")
                || normalized.startsWith("java.sql.preparedstatement.")
                || normalized.startsWith("java.sql.callablestatement.")
                || normalized.startsWith("java.sql.connection.preparestatement")
                || normalized.startsWith("java.sql.connection.preparecall")
                || normalized.startsWith("org.springframework.jdbc.")
                || normalized.startsWith("org.springframework.r2dbc.")
                || normalized.startsWith("jakarta.persistence.entitymanager.")
                || normalized.startsWith("javax.persistence.entitymanager.")
                || normalized.startsWith("org.hibernate.")
                || normalized.startsWith("org.jdbi.")
                || normalized.startsWith("org.jooq.dslcontext.");
    }
}
