package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeLockfileMapperTest {

    @Test
    void mapsNpmDependenciesNeverNodeSast() {
        Map<String, Object> dep = new HashMap<String, Object>();
        dep.put("ecosystem", "npm");
        dep.put("name", "lodash");
        dep.put("version", "4.17.21");
        Map<String, Object> project = new HashMap<String, Object>();
        project.put("lockfileDependencies", Collections.singletonList(dep));
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("project", project);

        List<ResolvedDependency> deps = NodeLockfileMapper.fromFacts(facts);
        assertEquals(1, deps.size());
        assertEquals("npm", deps.get(0).getEcosystem());
        assertEquals("lodash", deps.get(0).getPackageName());
        assertEquals("4.17.21", deps.get(0).getVersion());
        assertEquals(NodeLockfileMapper.RESOLUTION_SOURCE, deps.get(0).getResolutionSource());
        assertTrue(!"NODE_SAST".equalsIgnoreCase(deps.get(0).getEcosystem()));
    }

    @Test
    void mergeAddsMissingNpmWithoutDuplicating() {
        ResolvedDependency existing = ResolvedDependency.builder()
                .ecosystem("npm").packageName("lodash").version("4.17.21")
                .versionResolved(true).resolutionSource("lock").build();
        ResolvedDependency extra = ResolvedDependency.builder()
                .ecosystem("npm").packageName("leftpad").version("1.0.0")
                .versionResolved(true).resolutionSource(NodeLockfileMapper.RESOLUTION_SOURCE).build();
        ResolvedDependency skipped = ResolvedDependency.builder()
                .ecosystem("maven").packageName("foo:bar").version("1")
                .versionResolved(true).build();
        List<ResolvedDependency> merged = NodeLockfileMapper.mergeNpm(
                Collections.singletonList(existing), Arrays.asList(extra, skipped));
        assertEquals(2, merged.size());
        assertEquals("npm", merged.get(0).getEcosystem());
        assertEquals("npm", merged.get(1).getEcosystem());
    }

    @Test
    void handoffRememberAndTake() {
        NodeLockfileHandoffService handoff = new NodeLockfileHandoffService();
        ResolvedDependency dep = ResolvedDependency.builder()
                .ecosystem("npm").packageName("lodash").version("4.17.21")
                .versionResolved(true).build();
        handoff.remember(9L, Collections.singletonList(dep));
        List<ResolvedDependency> taken = handoff.take(9L);
        assertEquals(1, taken.size());
        assertTrue(handoff.take(9L).isEmpty());
    }
}
