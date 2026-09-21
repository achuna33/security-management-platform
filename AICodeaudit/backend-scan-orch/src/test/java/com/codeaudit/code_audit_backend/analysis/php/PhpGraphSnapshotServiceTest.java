package com.codeaudit.code_audit_backend.analysis.php;

import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import com.codeaudit.code_audit_backend.repository.PhpGraphSnapshotRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PhpGraphSnapshotServiceTest {

    @Test
    void diffReportsAddedDeletedAndModifiedRows() throws Exception {
        Neo4jService neo4j = mock(Neo4jService.class);
        PhpGraphSnapshotRepository repository = mock(PhpGraphSnapshotRepository.class);
        ObjectMapper mapper = new ObjectMapper();

        PhpGraphSnapshot from = snapshot(1L, "from",
                "{\"nodes\":[{\"key\":\"Method:a\",\"name\":\"old\"}],"
                        + "\"edges\":[{\"key\":\"CALLS:a->b\",\"type\":\"CALLS\"}]}");
        PhpGraphSnapshot to = snapshot(2L, "to",
                "{\"nodes\":[{\"key\":\"Method:a\",\"name\":\"new\"},"
                        + "{\"key\":\"Method:c\",\"name\":\"added\"}],"
                        + "\"edges\":[]}");
        when(repository.findByProjectIdAndBuildId(7L, "from")).thenReturn(Optional.of(from));
        when(repository.findByProjectIdAndBuildId(7L, "to")).thenReturn(Optional.of(to));

        PhpGraphSnapshotService service = new PhpGraphSnapshotService(neo4j, repository, mapper);
        Map<String, Object> diff = service.diff(7L, "from", "to");

        Map<?, ?> summary = (Map<?, ?>) diff.get("summary");
        assertEquals(1, summary.get("nodesAdded"));
        assertEquals(0, summary.get("nodesDeleted"));
        assertEquals(1, summary.get("nodesModified"));
        assertEquals(0, summary.get("edgesAdded"));
        assertEquals(1, summary.get("edgesDeleted"));
        assertEquals(3, summary.get("totalChanges"));
    }

    @Test
    void identicalSnapshotsInDifferentOrderHaveEmptyNormalizedDiff() throws Exception {
        Neo4jService neo4j = mock(Neo4jService.class);
        PhpGraphSnapshotRepository repository = mock(PhpGraphSnapshotRepository.class);
        ObjectMapper mapper = new ObjectMapper();
        String full = "{\"nodes\":["
                + "{\"key\":\"Method:php:a.php#A::run\",\"name\":\"run\"},"
                + "{\"key\":\"Method:php:b.php#B::sink\",\"name\":\"sink\"}],"
                + "\"edges\":[{\"key\":\"CALLS:php:a.php#A::run->php:b.php#B::sink\",\"type\":\"CALLS\"}]}";
        String shuffled = "{\"nodes\":["
                + "{\"key\":\"Method:php:b.php#B::sink\",\"name\":\"sink\"},"
                + "{\"key\":\"Method:php:a.php#A::run\",\"name\":\"run\"}],"
                + "\"edges\":[{\"key\":\"CALLS:php:a.php#A::run->php:b.php#B::sink\",\"type\":\"CALLS\"}]}";
        when(repository.findByProjectIdAndBuildId(7L, "full")).thenReturn(Optional.of(snapshot(1L, "full", full)));
        when(repository.findByProjectIdAndBuildId(7L, "incr")).thenReturn(Optional.of(snapshot(2L, "incr", shuffled)));

        PhpGraphSnapshotService service = new PhpGraphSnapshotService(neo4j, repository, mapper);
        Map<String, Object> diff = service.diff(7L, "full", "incr");
        Map<?, ?> summary = (Map<?, ?>) diff.get("summary");
        assertEquals(0, summary.get("totalChanges"), "full vs incremental same graph must be empty after key normalize");
        assertEquals(0, summary.get("nodesAdded"));
        assertEquals(0, summary.get("edgesAdded"));
    }

    @Test
    void captureReadsAllPhpGraphLayersAndPersistsCanonicalSnapshot() throws Exception {
        Neo4jService neo4j = mock(Neo4jService.class);
        PhpGraphSnapshotRepository repository = mock(PhpGraphSnapshotRepository.class);
        ObjectMapper mapper = new ObjectMapper();
        when(repository.findByProjectIdAndBuildId(7L, "build-1")).thenReturn(Optional.empty());

        final boolean[] callsQueryHasMr2aFields = {false};
        when(neo4j.executeQuery(anyString(), any(Map.class))).thenAnswer(invocation -> {
            String query = invocation.getArgument(0);
            if (query.contains("MATCH (a:Method)-[r:CALLS]->(b:Method)")) {
                callsQueryHasMr2aFields[0] = query.contains("r.primary AS primary")
                        && query.contains("r.targetsCount AS targetsCount")
                        && query.contains("r.aggregated AS aggregated");
                return Collections.singletonList(row(
                        "fromId", "php:a.php#A::run",
                        "toId", "php:b.php#B::sink",
                        "type", "CALLS",
                        "primary", true,
                        "targetsCount", 1,
                        "aggregated", false,
                        "polymorphic", false));
            }
            if (query.contains("MATCH (m:Method)")) {
                return Collections.singletonList(row("kind", "Method", "logicalId", "php:a.php#A::run",
                        "name", "run"));
            }
            if (query.contains("MATCH (n:PhpFile)")) {
                return Collections.singletonList(row("kind", "PhpFile", "logicalId", "php-file:7:a.php",
                        "path", "a.php"));
            }
            return Collections.emptyList();
        });

        PhpGraphSnapshotService service = new PhpGraphSnapshotService(neo4j, repository, mapper);
        service.capture(7L, "build-1");

        org.mockito.ArgumentCaptor<PhpGraphSnapshot> captor =
                org.mockito.ArgumentCaptor.forClass(PhpGraphSnapshot.class);
        org.mockito.Mockito.verify(repository).save(captor.capture());
        PhpGraphSnapshot saved = captor.getValue();
        assertEquals(7L, saved.getProjectId());
        assertEquals("build-1", saved.getBuildId());
        assertTrue(saved.getSnapshotJson().contains("Method:php:a.php#A::run"));
        assertTrue(saved.getSnapshotJson().contains("PhpFile:php-file:7:a.php"));
        assertTrue(callsQueryHasMr2aFields[0], "CALLS snapshot query must project M-R2a fields");
        assertTrue(saved.getSnapshotJson().contains("\"primary\":true")
                || saved.getSnapshotJson().contains("\"primary\": true"));
    }

    private static PhpGraphSnapshot snapshot(Long id, String buildId, String json) {
        PhpGraphSnapshot snapshot = new PhpGraphSnapshot();
        snapshot.setId(id);
        snapshot.setProjectId(7L);
        snapshot.setBuildId(buildId);
        snapshot.setSnapshotJson(json);
        return snapshot;
    }

    private static Map<String, Object> row(Object... values) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < values.length; i += 2) {
            result.put(String.valueOf(values[i]), values[i + 1]);
        }
        return result;
    }
}
