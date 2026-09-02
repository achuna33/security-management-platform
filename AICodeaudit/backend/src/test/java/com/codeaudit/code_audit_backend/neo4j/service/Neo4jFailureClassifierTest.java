package com.codeaudit.code_audit_backend.neo4j.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Neo4jFailureClassifierTest {

    @Test
    void detectsAuthenticationRateLimitFromNestedMessage() {
        RuntimeException failure = new RuntimeException("outer",
                new IllegalStateException("Error code 'Neo.ClientError.Security.AuthenticationRateLimit'; "
                        + "The client has provided incorrect authentication details too many times in a row."));

        assertTrue(Neo4jFailureClassifier.isAuthenticationFailure(failure));
    }

    @Test
    void ignoresGenericWriteFailure() {
        RuntimeException failure = new RuntimeException("Neo4j nodes batch write timeout");

        assertFalse(Neo4jFailureClassifier.isAuthenticationFailure(failure));
    }

    @Test
    void detectsNeo4jDeadlockAsTransientFailure() {
        RuntimeException failure = new RuntimeException("outer",
                new IllegalStateException("Error code 'Neo.TransientError.Transaction.DeadlockDetected'; "
                        + "ForsetiClient can't acquire EXCLUSIVE RELATIONSHIP(1)"));

        assertTrue(Neo4jFailureClassifier.isTransientFailure(failure));
    }

    @Test
    void doesNotTreatClientErrorsAsTransientFailure() {
        RuntimeException failure = new RuntimeException("Error code 'Neo.ClientError.Statement.SyntaxError'");

        assertFalse(Neo4jFailureClassifier.isTransientFailure(failure));
    }
}
