package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;

class AgentAuthorizationSchemaContractTest {
    @Test
    void upgradeFreshInstallAndFlywayUseIdenticalAdditiveDdl() throws Exception {
        byte[] upgrade = Files.readAllBytes(Paths.get("../docker/mysql/upgrade-agent-authz-v2.sql"));
        assertArrayEquals(upgrade, Files.readAllBytes(Paths.get("src/main/resources/schema.sql")));
        assertArrayEquals(upgrade, Files.readAllBytes(Paths.get("src/main/resources/db/migration/V5__agent_authorization_evidence_v2.sql")));
        String sql = new String(upgrade, StandardCharsets.UTF_8);
        assertTrue(sql.indexOf("CREATE TABLE IF NOT EXISTS audit_plan_unit") < sql.indexOf("SET @authz_v2_ddl"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("DROP TABLE"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("DELETE FROM"));
        assertTrue(sql.contains("uk_assessment_attempt"));
        assertTrue(sql.contains("uk_audit_plan_owner_v2"));
        assertTrue(sql.contains("unit_key_hash"));
    }
}
