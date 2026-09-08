package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactDiffServiceTest {

    private final ArtifactDiffService diffService = new ArtifactDiffService();

    @Test
    void diff_detectsAddedModifiedDeleted() {
        Map<String, String> base = new HashMap<String, String>();
        base.put("src/main/java/com/foo/Old.java", "aaa");
        base.put("src/main/java/com/foo/Keep.java", "same");
        base.put("src/main/java/com/foo/Changed.java", "old");

        Map<String, String> target = new HashMap<String, String>();
        target.put("src/main/java/com/foo/Keep.java", "same");
        target.put("src/main/java/com/foo/New.java", "bbb");
        target.put("src/main/java/com/foo/Changed.java", "new");

        ArtifactDiffService.ArtifactDiff diff = diffService.diff(base, target);
        assertEquals(1, diff.getAdded().size());
        assertEquals(1, diff.getModified().size());
        assertEquals(1, diff.getDeleted().size());
        assertEquals(2, diff.getChanged().size());
        assertEquals(0.75, diff.getChangeRatio(), 0.0001);
        assertTrue(diff.codeAddedOrDeleted());
    }

    @Test
    void dependencyManifestMatcherCoversSupportedPolyglotFiles() {
        assertTrue(ArtifactPathNormalizer.isDependencyManifest("services/api/requirements-prod.txt"));
        assertTrue(ArtifactPathNormalizer.isDependencyManifest("reports/syft-output.json"));
        assertTrue(ArtifactPathNormalizer.isDependencyManifest("bom/app.cdx.json"));
        assertTrue(ArtifactPathNormalizer.isDependencyManifest("src/App.csproj"));
    }

    @Test
    void frameworkAndReflectionConfigurationParticipateInSemanticDiff() {
        assertTrue(ArtifactPathNormalizer.isCallGraphSemanticConfig(
                "BOOT-INF/classes/application-prod.yml"));
        assertTrue(ArtifactPathNormalizer.isCallGraphSemanticConfig(
                "META-INF/native-image/app/reflect-config.json"));
        assertTrue(ArtifactPathNormalizer.isCallGraphSemanticConfig(
                "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"));

        Map<String, String> base = new HashMap<String, String>();
        base.put("BOOT-INF/classes/application.yml", "old");
        Map<String, String> target = new HashMap<String, String>();
        target.put("BOOT-INF/classes/application.yml", "new");

        assertTrue(diffService.diff(base, target).callGraphSemanticConfigChanged());
    }
}
