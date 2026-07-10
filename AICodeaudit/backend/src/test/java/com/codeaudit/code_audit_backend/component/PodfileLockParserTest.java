package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PodfileLockParserTest {

    private final PodfileLockParser parser = new PodfileLockParser();

    @Test
    void parse_extractsPodsFromLock() {
        String lock = "PODS:\n"
                + "  - Alamofire (5.4.3)\n"
                + "  - Firebase/Core (8.1.1):\n"
                + "    - Firebase/CoreOnly (= 8.1.1)\n"
                + "DEPENDENCIES:\n"
                + "  - Alamofire (~> 5.4)\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "Podfile.lock");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d -> "Alamofire".equals(d.getPackageName()) && "5.4.3".equals(d.getVersion())));
        assertEquals(EcosystemNormalizer.COCOAPODS, deps.get(0).getEcosystem());
    }

    @Test
    void parse_skipsLocalPods() {
        String lock = "PODS:\n"
                + "  - MyLocalPod (from `../MyLocalPod`)\n"
                + "DEPENDENCIES:\n";
        List<ResolvedDependency> deps = parser.parse(lock.getBytes(StandardCharsets.UTF_8), "Podfile.lock");
        assertEquals(0, deps.size());
    }
}
