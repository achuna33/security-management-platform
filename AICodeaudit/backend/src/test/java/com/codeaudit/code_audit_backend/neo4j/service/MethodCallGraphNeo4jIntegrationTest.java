package com.codeaudit.code_audit_backend.neo4j.service;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Record;
import org.neo4j.driver.Session;
import org.neo4j.driver.Transaction;
import org.neo4j.driver.Values;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MethodCallGraphNeo4jIntegrationTest {

    private static final String ENABLE_FLAG = "CALLGRAPH_NEO4J_INTEGRATION";
    private static final int WRITE_MAX_ATTEMPTS = 4;
    private static final String NODE_WRITE_CYPHER =
            "UNWIND $methods AS m "
                    + "WITH m ORDER BY m.id "
                    + "MERGE (n:Method {id: m.id}) "
                    + "ON CREATE SET n.name = m.name, n.className = m.className, "
                    + "              n.signature = m.signature, n.projectId = m.projectId, n.logicalId = m.logicalId "
                    + "ON MATCH  SET n.name = m.name, n.className = m.className, "
                    + "              n.signature = m.signature, n.projectId = m.projectId, n.logicalId = m.logicalId";
    private static final String REL_WRITE_CYPHER =
            "UNWIND $rels AS r "
                    + "WITH r ORDER BY r.callerId, r.calleeId "
                    + "MATCH (a:Method {id: r.callerId}) "
                    + "MATCH (b:Method {id: r.calleeId}) "
                    + "MERGE (a)-[rel:CALLS]->(b) "
                    + "ON CREATE SET rel.sources = coalesce(r.sources, []), "
                    + "              rel.syntheticReason = r.syntheticReason "
                    + "ON MATCH SET rel.sources = coalesce(rel.sources, []) + "
                    + "              [s IN coalesce(r.sources, []) WHERE NOT s IN coalesce(rel.sources, [])], "
                    + "             rel.syntheticReason = CASE "
                    + "               WHEN r.syntheticReason IS NULL THEN rel.syntheticReason "
                    + "               WHEN rel.syntheticReason IS NULL THEN r.syntheticReason "
                    + "               WHEN rel.syntheticReason = r.syntheticReason THEN rel.syntheticReason "
                    + "               ELSE rel.syntheticReason + ',' + r.syntheticReason END";

    @Test
    void concurrentRelationshipWritesRecoverFromTransientDeadlocksAgainstRealNeo4j() throws Exception {
        Assumptions.assumeTrue("true".equalsIgnoreCase(System.getenv(ENABLE_FLAG)),
                "Set " + ENABLE_FLAG + "=true to run the real Neo4j integration stress test");
        String uri = envOrDefault("CALLGRAPH_NEO4J_URI", "bolt://127.0.0.1:7687");
        String user = envOrDefault("CALLGRAPH_NEO4J_USER", "neo4j");
        String password = System.getenv("CALLGRAPH_NEO4J_PASSWORD");
        Assumptions.assumeTrue(password != null && password.length() > 0,
                "Set CALLGRAPH_NEO4J_PASSWORD to run the real Neo4j integration stress test");

        Driver driver = GraphDatabase.driver(uri, AuthTokens.basic(user, password));
        long projectId = 890000000000L + (System.currentTimeMillis() % 1000000000L);
        List<Map<String, Object>> nodes = buildNodes(projectId, 36);
        List<Map<String, Object>> relationships = buildRelationships(nodes);
        List<Map<String, Object>> reversedNodes = reversedCopy(nodes);
        List<Map<String, Object>> reversedRelationships = reversedCopy(relationships);

        try {
            waitForDatabase(driver);
            cleanupProject(driver, projectId);
            writeNodes(driver, nodes);
            runConcurrentRelationshipWrites(driver, nodes, reversedNodes,
                    relationships, reversedRelationships);

            assertEquals(nodes.size(), countMethods(driver, projectId));
            assertEquals(relationships.size(), countRelationships(driver, projectId));
        } finally {
            cleanupProject(driver, projectId);
            driver.close();
        }
    }

    private static void runConcurrentRelationshipWrites(Driver driver,
                                                        List<Map<String, Object>> nodes,
                                                        List<Map<String, Object>> reversedNodes,
                                                        List<Map<String, Object>> relationships,
                                                        List<Map<String, Object>> reversedRelationships)
            throws Exception {
        int workers = 8;
        int iterations = 6;
        ExecutorService executor = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Void>> futures = new ArrayList<Future<Void>>();
        try {
            for (int i = 0; i < workers; i++) {
                final int workerNo = i;
                futures.add(executor.submit(new Callable<Void>() {
                    @Override
                    public Void call() throws Exception {
                        start.await();
                        for (int iteration = 0; iteration < iterations; iteration++) {
                            List<Map<String, Object>> nodeBatch =
                                    workerNo % 2 == 0 ? nodes : reversedNodes;
                            List<Map<String, Object>> relBatch =
                                    workerNo % 2 == 0 ? relationships : reversedRelationships;
                            if (iteration % 2 == 1) {
                                relBatch = shuffledCopy(relBatch, workerNo * 31L + iteration);
                            }
                            final List<Map<String, Object>> nodesToWrite = nodeBatch;
                            final List<Map<String, Object>> relationshipsToWrite = relBatch;
                            writeWithTransientRetry(new Neo4jWrite() {
                                @Override
                                public void execute() {
                                    writeNodes(driver, nodesToWrite);
                                }
                            });
                            writeWithTransientRetry(new Neo4jWrite() {
                                @Override
                                public void execute() {
                                    writeRelationships(driver, relationshipsToWrite);
                                }
                            });
                        }
                        return null;
                    }
                }));
            }
            start.countDown();
            for (Future<Void> future : futures) {
                future.get();
            }
        } finally {
            executor.shutdownNow();
        }
    }

    private static void waitForDatabase(Driver driver) throws Exception {
        Exception lastFailure = null;
        for (int attempt = 0; attempt < 60; attempt++) {
            try (Session session = driver.session()) {
                session.run("RETURN 1").consume();
                return;
            } catch (Exception e) {
                lastFailure = e;
                Thread.sleep(500L);
            }
        }
        throw lastFailure;
    }

    private static void cleanupProject(Driver driver, long projectId) {
        try (Session session = driver.session()) {
            session.run("MATCH (m:Method) WHERE m.projectId = $projectId DETACH DELETE m",
                    Values.parameters("projectId", projectId)).consume();
        }
    }

    private static void writeNodes(Driver driver, List<Map<String, Object>> nodes) {
        try (Session session = driver.session();
             Transaction tx = session.beginTransaction()) {
            tx.run(NODE_WRITE_CYPHER, Values.parameters("methods", nodes)).consume();
            tx.commit();
        }
    }

    private static void writeRelationships(Driver driver, List<Map<String, Object>> relationships) {
        try (Session session = driver.session();
             Transaction tx = session.beginTransaction()) {
            tx.run(REL_WRITE_CYPHER, Values.parameters("rels", relationships)).consume();
            tx.commit();
        }
    }

    private static void writeWithTransientRetry(Neo4jWrite write) {
        RuntimeException lastFailure = null;
        for (int attempt = 1; attempt <= WRITE_MAX_ATTEMPTS; attempt++) {
            try {
                write.execute();
                return;
            } catch (RuntimeException e) {
                lastFailure = e;
                if (!Neo4jFailureClassifier.isTransientFailure(e) || attempt == WRITE_MAX_ATTEMPTS) {
                    throw e;
                }
                try {
                    Thread.sleep(75L * attempt + ThreadLocalRandom.current().nextLong(51L));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException("Interrupted while retrying transient Neo4j write failure", interrupted);
                }
            }
        }
        throw lastFailure != null ? lastFailure
                : new IllegalStateException("Neo4j write retry exited without result");
    }

    private interface Neo4jWrite {
        void execute();
    }

    private static long countMethods(Driver driver, long projectId) {
        try (Session session = driver.session()) {
            Record record = session.run(
                    "MATCH (m:Method) WHERE m.projectId = $projectId RETURN count(m) AS cnt",
                    Values.parameters("projectId", projectId)).single();
            return record.get("cnt").asLong();
        }
    }

    private static long countRelationships(Driver driver, long projectId) {
        try (Session session = driver.session()) {
            Record record = session.run(
                    "MATCH (:Method {projectId: $projectId})-[r:CALLS]->(:Method {projectId: $projectId}) "
                            + "RETURN count(r) AS cnt",
                    Values.parameters("projectId", projectId)).single();
            return record.get("cnt").asLong();
        }
    }

    private static List<Map<String, Object>> buildNodes(long projectId, int count) {
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < count; i++) {
            String logicalId = "com.example.CallGraphStress.method" + i + "()V";
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("id", projectId + "\u001f" + logicalId);
            node.put("logicalId", logicalId);
            node.put("name", "method" + i);
            node.put("className", "com.example.CallGraphStress");
            node.put("signature", "()V");
            node.put("projectId", projectId);
            nodes.add(node);
        }
        return nodes;
    }

    private static List<Map<String, Object>> buildRelationships(List<Map<String, Object>> nodes) {
        List<Map<String, Object>> relationships = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < nodes.size(); i++) {
            for (int offset = 1; offset <= 3; offset++) {
                int calleeIndex = (i + offset) % nodes.size();
                Map<String, Object> rel = new HashMap<String, Object>();
                rel.put("callerId", nodes.get(i).get("id"));
                rel.put("calleeId", nodes.get(calleeIndex).get("id"));
                rel.put("sources", Collections.singletonList("SOURCE"));
                relationships.add(rel);
            }
        }
        return relationships;
    }

    private static List<Map<String, Object>> reversedCopy(List<Map<String, Object>> source) {
        List<Map<String, Object>> copy = new ArrayList<Map<String, Object>>(source);
        Collections.reverse(copy);
        return copy;
    }

    private static List<Map<String, Object>> shuffledCopy(List<Map<String, Object>> source, long seed) {
        List<Map<String, Object>> copy = new ArrayList<Map<String, Object>>(source);
        Collections.shuffle(copy, new Random(seed));
        return copy;
    }

    private static String envOrDefault(String name, String defaultValue) {
        String value = System.getenv(name);
        return value == null || value.length() == 0 ? defaultValue : value;
    }
}
