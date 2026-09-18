package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;
import org.neo4j.driver.exceptions.ServiceUnavailableException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanPipelineWorkerNeo4jTest {

    @Test
    void detectsBoltUnavailableAndThrowsHumanMessage() {
        ServiceUnavailableException unavailable = new ServiceUnavailableException(
                "Unable to connect to 127.0.0.1:7687, ensure the database is running");
        assertTrue(ScanPipelineWorker.isNeo4jUnavailable(unavailable));
        assertTrue(ScanPipelineWorker.isNeo4jUnavailable(new RuntimeException("wrap", unavailable)));
        IllegalStateException thrown = assertThrows(IllegalStateException.class, new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() {
                ScanPipelineWorker.throwIfNeo4jUnavailable(unavailable);
            }
        });
        assertTrue(thrown.getMessage().contains("请启动 Neo4j"));
        assertFalse(ScanPipelineWorker.isNeo4jUnavailable(new IllegalStateException("other")));
    }
}
