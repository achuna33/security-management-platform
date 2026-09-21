package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Neo4jCancellationGuardTest {

    @AfterEach
    void unbind() {
        Neo4jCancellationGuard.unbind();
    }

    @Test
    void throwIfCancelledWhenProbeTrue() {
        final AtomicBoolean cancelled = new AtomicBoolean(true);
        Neo4jCancellationGuard.bind(new Neo4jCancellationGuard.Probe() {
            @Override
            public boolean isCancelled() {
                return cancelled.get();
            }
        });
        assertThrows(ScanCancelledException.class, Neo4jCancellationGuard::throwIfCancelled);
    }

    @Test
    void doesNotThrowWhenNotCancelled() {
        Neo4jCancellationGuard.bind(new Neo4jCancellationGuard.Probe() {
            @Override
            public boolean isCancelled() {
                return false;
            }
        });
        assertDoesNotThrow(Neo4jCancellationGuard::throwIfCancelled);
    }
}
