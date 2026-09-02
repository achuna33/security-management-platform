package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvVulnJsonMapperTest {

    @Test
    void mapAdvisory_mergesDuplicatePackageRows() {
        String json = "{"
                + "\"id\":\"GHSA-dup-test\","
                + "\"summary\":\"dup affected\","
                + "\"affected\":["
                + "  {\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},"
                + "   \"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.20\"}]}]},"
                + "  {\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},"
                + "   \"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.21\"}]}]}"
                + "]}";
        JSONObject vuln = JSON.parseObject(json);

        List<VulnIntelEntry> entries = OsvVulnJsonMapper.mapAdvisory(vuln, "npm", LocalDateTime.now());

        assertEquals(1, entries.size());
        assertEquals("lodash", entries.get(0).getPackageName());
        assertEquals("GHSA-dup-test", entries.get(0).getOsvId());
        assertTrue(entries.get(0).getAffectedVersions().contains("[0, 4.17.20)"));
        assertTrue(entries.get(0).getAffectedVersions().contains("[0, 4.17.21)"));
    }
}
