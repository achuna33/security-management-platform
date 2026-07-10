package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CargoWorkspaceParserTest {

    private final CargoTomlParser parser = new CargoTomlParser();

    @Test
    void parse_resolvesWorkspaceDependencies() {
        CargoWorkspaceRegistry workspace = new CargoWorkspaceRegistry();
        workspace.ingest(("[workspace]\nmembers = [\"app\", \"crates/*\"]\n\n"
                + "[workspace.dependencies]\n"
                + "serde = \"1.0.193\"\n"
                + "tokio = { version = \"1.28.0\", features = [\"full\"] }\n")
                .getBytes(StandardCharsets.UTF_8));

        String member = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n"
                + "[dependencies]\n"
                + "serde = { workspace = true }\n"
                + "tokio.workspace = true\n";
        List<ResolvedDependency> deps = parser.parse(
                member.getBytes(StandardCharsets.UTF_8), "app/Cargo.toml", workspace);
        assertEquals(2, deps.size());
        assertTrueContains(deps, "serde", "1.0.193");
        assertTrueContains(deps, "tokio", "1.28.0");
        assertTrue(workspace.appliesTo("app/Cargo.toml"));
        assertTrue(workspace.appliesTo("crates/foo/Cargo.toml"));
        assertFalse(workspace.appliesTo("other/Cargo.toml"));
    }

    private static void assertTrueContains(List<ResolvedDependency> deps, String name, String version) {
        boolean found = false;
        for (ResolvedDependency dep : deps) {
            if (name.equals(dep.getPackageName()) && version.equals(dep.getVersion())) {
                found = true;
                break;
            }
        }
        if (!found) {
            throw new AssertionError("Missing " + name + "@" + version);
        }
    }
}
